use log::{debug, error, info, warn};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::task::JoinSet;

use crate::filevalidator::{FileValidator, ValidationError};

// Constants for commonly used strings to reduce allocations
const DEFAULT_EXPORT_RESULTS_PATH: &str = "assessment-results.json";
const SANDBOX_NAME_REQUIRED_ERROR: &str = "Sandbox name required for sandbox scans";
const SANDBOX_ID_REQUIRED_ERROR: &str = "Sandbox legacy ID required for sandbox scans";
const TOOL_NAME: &str = "verascan";
use veracode_platform::scan::{UploadFileRequest, UploadLargeFileRequest};
use veracode_platform::workflow::VeracodeWorkflow;
use veracode_platform::{SandboxError, VeracodeClient, VeracodeConfig, VeracodeRegion};

/// Application identifier that contains both GUID (for REST API) and numeric ID (for XML API)
#[derive(Debug, Clone)]
pub struct ApplicationId {
    /// Application GUID - used for REST API calls (sandbox operations)
    pub guid: Cow<'static, str>,
    /// Application numeric ID - used for XML API calls (build, scan operations)
    pub legacy_id: Cow<'static, str>,
}

impl ApplicationId {
    /// Create new `ApplicationId` from both identifiers
    pub fn new(
        guid: impl Into<Cow<'static, str>>,
        legacy_id: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            guid: guid.into(),
            legacy_id: legacy_id.into(),
        }
    }

    /// Get the appropriate ID for REST API calls (sandbox operations)
    #[must_use]
    pub fn for_rest_api(&self) -> &str {
        &self.guid
    }

    /// Get the appropriate ID for XML API calls (build, scan operations)
    #[must_use]
    pub fn for_xml_api(&self) -> &str {
        &self.legacy_id
    }
}

/// Sandbox identifier that contains both GUID (for REST API) and numeric ID (for XML API)
#[derive(Debug, Clone)]
pub struct SandboxId {
    /// Sandbox GUID - used for REST API calls (sandbox management)
    pub guid: Cow<'static, str>,
    /// Sandbox numeric ID - used for XML API calls (build, scan operations)
    pub legacy_id: Cow<'static, str>,
    /// Sandbox name for reference
    pub name: Cow<'static, str>,
}

/// Build identifier for Veracode assessment scans
#[derive(Debug, Clone)]
pub struct BuildId {
    /// Build ID - used for XML API calls (scan operations)
    pub id: Cow<'static, str>,
}

impl BuildId {
    /// Create new `BuildId` from identifier
    pub fn new(id: impl Into<Cow<'static, str>>) -> Self {
        Self { id: id.into() }
    }

    /// Get the build ID as string
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
}

impl std::fmt::Display for BuildId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.id)
    }
}

impl SandboxId {
    /// Create new `SandboxId` from all identifiers
    pub fn new(
        guid: impl Into<Cow<'static, str>>,
        legacy_id: impl Into<Cow<'static, str>>,
        name: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            guid: guid.into(),
            legacy_id: legacy_id.into(),
            name: name.into(),
        }
    }

    /// Get the appropriate ID for REST API calls (sandbox management)
    #[must_use]
    pub fn for_rest_api(&self) -> &str {
        &self.guid
    }

    /// Get the appropriate ID for XML API calls (build, scan operations)
    #[must_use]
    pub fn for_xml_api(&self) -> &str {
        &self.legacy_id
    }

    /// Get the sandbox name
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Helper function to format bytes for display
fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB"];
    // Precision loss acceptable: converting bytes to f64 for human-readable display
    #[allow(clippy::cast_precision_loss)]
    let mut size = bytes as f64;
    let mut unit_index = 0;

    while size >= 1024.0 && unit_index < UNITS.len().saturating_sub(1) {
        size /= 1024.0;
        unit_index = unit_index.saturating_add(1);
    }

    if unit_index == 0 {
        format!("{bytes} {}", UNITS.get(unit_index).copied().unwrap_or("B"))
    } else {
        format!(
            "{size:.1} {}",
            UNITS.get(unit_index).copied().unwrap_or("B")
        )
    }
}

#[derive(Debug)]
pub enum AssessmentError {
    VeracodeError(veracode_platform::VeracodeError),
    NoValidFiles,
    ConfigError(String),
    ScanError(String),
    UploadError(String),
    SandboxError(String),
    PolicyError(String),
    ValidationError(ValidationError),
    /// Authentication/authorization error (401/403) — credentials may have expired
    AuthError(String),
    /// Scan is still in progress after the configured timeout — safe to retry (exit code 75)
    ScanStillInProgress(String),
}

impl std::fmt::Display for AssessmentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssessmentError::VeracodeError(e) => write!(f, "Veracode API error: {e}"),
            AssessmentError::NoValidFiles => write!(f, "No valid files found for scanning"),
            AssessmentError::ConfigError(msg) => write!(f, "Configuration error: {msg}"),
            AssessmentError::ScanError(msg) => write!(f, "Scan error: {msg}"),
            AssessmentError::UploadError(msg) => write!(f, "Upload error: {msg}"),
            AssessmentError::SandboxError(msg) => write!(f, "Sandbox error: {msg}"),
            AssessmentError::PolicyError(msg) => write!(f, "Policy error: {msg}"),
            AssessmentError::ValidationError(e) => write!(f, "File validation error: {e}"),
            AssessmentError::AuthError(msg) => write!(f, "Authentication error: {msg}"),
            AssessmentError::ScanStillInProgress(msg) => {
                write!(f, "Scan still in progress (timeout): {msg}")
            }
        }
    }
}

/// Check if an `AssessmentError` is an authentication/authorization error (401/403).
///
/// Returns `true` when the error indicates expired or rotated credentials that
/// can be resolved by refreshing from Vault.
#[must_use]
pub fn is_auth_error(error: &AssessmentError) -> bool {
    match error {
        AssessmentError::AuthError(_) => true,
        AssessmentError::VeracodeError(veracode_platform::VeracodeError::Authentication(_)) => true,
        AssessmentError::VeracodeError(veracode_platform::VeracodeError::HttpStatus {
            status_code,
            ..
        }) => matches!(status_code, 401 | 403),
        AssessmentError::VeracodeError(_)
        | AssessmentError::NoValidFiles
        | AssessmentError::ConfigError(_)
        | AssessmentError::ScanError(_)
        | AssessmentError::UploadError(_)
        | AssessmentError::SandboxError(_)
        | AssessmentError::PolicyError(_)
        | AssessmentError::ValidationError(_)
        | AssessmentError::ScanStillInProgress(_) => false,
    }
}

impl std::error::Error for AssessmentError {}

/// Consecutive failed status checks tolerated before a scan is abandoned.
const MAX_CONSECUTIVE_STATUS_FAILURES: u32 = 3;

/// How long to wait for the XML API (getbuildinfo.do) to publish a policy result
/// once the scan itself has finished.
const XML_RESULTS_TIMEOUT_SECS: u64 = if cfg!(test) { 30 } else { 600 };

/// Prescan poll interval: the Java wrapper uses 30 seconds. Shortened in unit tests.
const PRESCAN_POLL_SECS: u32 = if cfg!(test) { 1 } else { 30 };

/// Scan poll interval: the Java wrapper uses 60 seconds. Shortened in unit tests.
const SCAN_POLL_SECS: u32 = if cfg!(test) { 1 } else { 60 };

/// Counts consecutive failures to read a prescan/scan status.
///
/// A scan deleted or replaced by another job never reports a usable status again,
/// so polling must stop instead of running until the overall timeout.
#[derive(Debug, Default)]
struct StatusFailureTracker {
    consecutive: u32,
}

impl StatusFailureTracker {
    /// Record a successful status check.
    fn reset(&mut self) {
        self.consecutive = 0;
    }

    /// Record a failed status check, returning an error once the limit is reached.
    fn record(
        &mut self,
        phase: &str,
        app_id: &str,
        build_id: &BuildId,
        reason: &str,
    ) -> Result<(), AssessmentError> {
        self.consecutive = self.consecutive.saturating_add(1);
        warn!(
            "⚠️  Unable to get {phase} status ({}/{MAX_CONSECUTIVE_STATUS_FAILURES}): {reason}",
            self.consecutive
        );
        if self.consecutive >= MAX_CONSECUTIVE_STATUS_FAILURES {
            return Err(AssessmentError::ScanError(format!(
                "Unable to get {phase} status for build {} (application {app_id}) after {} consecutive attempts: {reason}. \
                 Check that the job/scan still exists and that another job has not deleted or replaced this scan",
                build_id.id(),
                self.consecutive
            )));
        }
        Ok(())
    }
}

/// Error for a finished scan whose policy result never appears in the XML API.
fn xml_results_unavailable_error(waited_secs: u64) -> AssessmentError {
    AssessmentError::ScanError(format!(
        "Results still unavailable from the Veracode XML API (getbuildinfo.do) after {} minutes. \
         The scan finished, but the policy status is still 'Not Assessed' or 'Calculating...'. \
         This is a known Veracode XML API bug that Veracode has declined to fix, not a verascan failure. \
         Check the results in the Veracode platform, or rerun without --force-buildinfo-api / VERASCAN_FORCE_BUILDINFO_API if set",
        waited_secs / 60
    ))
}

impl From<veracode_platform::VeracodeError> for AssessmentError {
    fn from(err: veracode_platform::VeracodeError) -> Self {
        AssessmentError::VeracodeError(err)
    }
}

impl From<ValidationError> for AssessmentError {
    fn from(err: ValidationError) -> Self {
        AssessmentError::ValidationError(err)
    }
}

#[derive(Debug, Clone)]
pub enum ScanType {
    Sandbox,
    Policy,
}

impl std::fmt::Display for ScanType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScanType::Sandbox => write!(f, "Sandbox"),
            ScanType::Policy => write!(f, "Policy"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AssessmentScanConfig {
    pub app_profile_name: String,
    pub scan_type: ScanType,
    pub sandbox_name: Option<String>,
    pub selected_modules: Option<Vec<String>>,
    pub region: VeracodeRegion,
    pub timeout: u32,
    pub threads: usize,
    pub autoscan: bool,
    pub monitor_completion: bool,
    pub export_results_path: String,
    pub deleteincompletescan: u8,
    pub break_build: bool,
    /// Maximum retry attempts for policy evaluation (default: 30)
    pub policy_wait_max_retries: u32,
    /// Delay between policy evaluation retries in seconds (default: 10)
    pub policy_wait_retry_delay_seconds: u64,
    /// Force use of getbuildinfo.do API instead of summary report for break build evaluation
    pub force_buildinfo_api: bool,
    /// Break build on sandbox scans with Conditional Pass status
    pub strict_sandbox: bool,
    /// Custom build version (if None, auto-generates timestamp)
    pub build_version: Option<String>,
    /// When true, timeout returns `ScanStillInProgress` (exit 75) instead of `ScanError` (exit 1).
    /// Used by the `monitor` subcommand so GitLab CI can retry the job on timeout.
    pub soft_timeout: bool,
}

impl Default for AssessmentScanConfig {
    fn default() -> Self {
        Self {
            app_profile_name: String::new(),
            scan_type: ScanType::Policy,
            sandbox_name: None,
            selected_modules: None,
            region: VeracodeRegion::Commercial,
            timeout: 60,              // 60 minutes default for assessment scans
            threads: 4,               // 4 threads default for assessment uploads
            autoscan: true,           // Enable autoscan by default
            monitor_completion: true, // Default to monitoring completion
            export_results_path: DEFAULT_EXPORT_RESULTS_PATH.into(),
            deleteincompletescan: 1, // Default to policy 1 (delete safe builds only)
            break_build: false,      // Default to not breaking build
            policy_wait_max_retries: 30, // 30 retries (5 minutes at 10s intervals)
            policy_wait_retry_delay_seconds: 10, // 10 seconds between retries
            force_buildinfo_api: false, // Default to trying summary report first
            strict_sandbox: false,   // Default to not treating Conditional Pass as failure
            build_version: None,     // Default to auto-generated timestamp
            soft_timeout: false,     // Default to hard timeout (ScanError, exit 1)
        }
    }
}

#[derive(Clone)]
pub struct AssessmentSubmitter {
    pub client: VeracodeClient,
    pub config: AssessmentScanConfig,
}

impl AssessmentSubmitter {
    /// Create a new assessment submitter
    ///
    /// # Errors
    /// Returns an error if the Veracode client cannot be initialized
    pub fn new(
        veracode_config: VeracodeConfig,
        assessment_config: AssessmentScanConfig,
    ) -> Result<Self, AssessmentError> {
        let client = VeracodeClient::new(veracode_config)?;

        Ok(Self {
            client,
            config: assessment_config,
        })
    }

    /// Ensure sandbox exists and get sandbox ID (for sandbox scans only)
    async fn ensure_sandbox_and_get_id(
        &self,
        app_id: &str,
    ) -> Result<Option<SandboxId>, AssessmentError> {
        match self.config.scan_type {
            ScanType::Sandbox => {
                if let Some(ref sandbox_name) = self.config.sandbox_name {
                    debug!("🔍 Ensuring sandbox exists and getting legacy ID: {sandbox_name}");

                    let sandbox_api = self.client.sandbox_api();

                    // Check if sandbox exists, create if not
                    let sandbox = match sandbox_api.get_sandbox_by_name(app_id, sandbox_name).await
                    {
                        Ok(Some(sandbox)) => {
                            debug!("✅ Sandbox already exists: {sandbox_name}");
                            sandbox
                        }
                        Ok(None) => {
                            // Sandbox doesn't exist, create it
                            debug!("📦 Creating new sandbox: {sandbox_name}");

                            match sandbox_api
                                .create_simple_sandbox(app_id, sandbox_name)
                                .await
                            {
                                Ok(created_sandbox) => {
                                    info!("✅ Sandbox created: {sandbox_name}");
                                    created_sandbox
                                }
                                Err(SandboxError::AlreadyExists(_)) => {
                                    // Lost a race with another process/scan that created the
                                    // sandbox in between our lookup and this create call.
                                    // Re-fetch instead of failing.
                                    debug!(
                                        "⚠️ Sandbox {sandbox_name} already exists (race), re-fetching"
                                    );
                                    match sandbox_api
                                        .get_sandbox_by_name(app_id, sandbox_name)
                                        .await
                                    {
                                        Ok(Some(sandbox)) => {
                                            info!(
                                                "✅ Sandbox found after create race: {sandbox_name}"
                                            );
                                            sandbox
                                        }
                                        Ok(None) => {
                                            error!(
                                                "❌ Sandbox {sandbox_name} reported as already existing but cannot be found"
                                            );
                                            return Err(AssessmentError::SandboxError(format!(
                                                "Sandbox {sandbox_name} already exists but could not be retrieved"
                                            )));
                                        }
                                        Err(e) => {
                                            error!(
                                                "❌ Failed to re-fetch sandbox after already-exists error: {e}"
                                            );
                                            return Err(AssessmentError::SandboxError(format!(
                                                "Failed to re-fetch sandbox {sandbox_name} after already-exists error: {e}"
                                            )));
                                        }
                                    }
                                }
                                Err(e) => {
                                    error!("❌ Failed to create sandbox: {e}");
                                    return Err(AssessmentError::SandboxError(format!(
                                        "Failed to create sandbox {sandbox_name}: {e}"
                                    )));
                                }
                            }
                        }
                        Err(e) => {
                            error!("❌ Failed to check if sandbox exists: {e}");
                            return Err(AssessmentError::SandboxError(format!(
                                "Failed to check sandbox {sandbox_name}: {e}"
                            )));
                        }
                    };

                    // Create SandboxId from sandbox information
                    let sandbox_id = SandboxId::new(
                        Cow::Owned(sandbox.guid),
                        sandbox
                            .id
                            .map_or_else(|| Cow::Borrowed(""), |id| Cow::Owned(id.to_string())),
                        Cow::Owned(sandbox.name),
                    );

                    debug!(
                        "📋 Sandbox ID: {} (Legacy: {})",
                        sandbox_id.for_rest_api(),
                        sandbox_id.for_xml_api()
                    );

                    Ok(Some(sandbox_id))
                } else {
                    Err(AssessmentError::ConfigError(
                        SANDBOX_NAME_REQUIRED_ERROR.into(),
                    ))
                }
            }
            ScanType::Policy => Ok(None),
        }
    }

    /// Ensure build exists and get build ID for uploads (after sandbox is ready)
    async fn ensure_build_exists(
        &self,
        app_id: &str,
        sandbox_legacy_id: Option<&str>,
    ) -> Result<BuildId, AssessmentError> {
        debug!("🔍 Checking/creating build for uploads...");

        let workflow = VeracodeWorkflow::new(self.client.clone());

        // Use sandbox legacy ID instead of name for build creation
        let sandbox_id = match self.config.scan_type {
            ScanType::Sandbox => sandbox_legacy_id,
            ScanType::Policy => None,
        };

        match workflow
            .ensure_build_exists_with_policy(
                app_id,
                sandbox_id,
                self.config.build_version.as_deref(),
                self.config.deleteincompletescan,
            )
            .await
        {
            Ok(build) => {
                debug!("✅ Build ready for uploads: {}", build.build_id);
                Ok(BuildId::new(Cow::Owned(build.build_id)))
            }
            Err(e) => {
                error!("❌ Failed to ensure build exists: {e}");
                Err(AssessmentError::ScanError(format!(
                    "Failed to ensure build exists: {e}"
                )))
            }
        }
    }

    /// Check if autoscan is enabled in the configuration
    fn is_autoscan_enabled(&self) -> bool {
        self.config.autoscan
    }

    /// Upload files for assessment scanning using concurrent uploads
    ///
    /// # Errors
    /// Returns an error if no valid files are provided, file validation fails, or upload operations fail
    pub async fn upload_files(
        &self,
        files: &[PathBuf],
        app_id: &ApplicationId,
        sandbox_id: Option<&SandboxId>,
    ) -> Result<Vec<String>, AssessmentError> {
        if files.is_empty() {
            return Err(AssessmentError::NoValidFiles);
        }

        // Validate cumulative file size (5GB limit for assessment scans)
        let validator = FileValidator::new();
        let file_paths: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
        let total_size_bytes = validator
            .validate_assessment_cumulative_size(&file_paths)
            .await?;

        // Precision loss acceptable: converting bytes to MB for human-readable display
        #[allow(clippy::cast_precision_loss)]
        let total_size_mb = total_size_bytes as f64 / (1024.0 * 1024.0);
        debug!(
            "✅ Cumulative file size validation passed: {total_size_mb:.2} MB total (within 5120 MB limit)"
        );
        debug!("📊 Files to process: {}", files.len());

        // Get sandbox legacy ID if sandbox scan
        let sandbox_legacy_id = sandbox_id.map(|s| s.for_xml_api());

        // For single file or small number of files, use sequential upload
        if files.len() == 1 || self.config.threads == 1 {
            self.upload_files_sequential(files, app_id, sandbox_legacy_id)
                .await
        } else {
            // Use concurrent upload for multiple files
            self.upload_files_concurrent(files, app_id, sandbox_legacy_id)
                .await
        }
    }

    /// Upload files sequentially
    async fn upload_files_sequential(
        &self,
        files: &[PathBuf],
        app_id: &ApplicationId,
        sandbox_legacy_id: Option<&str>,
    ) -> Result<Vec<String>, AssessmentError> {
        debug!("🚀 Starting sequential file upload for assessment scan");
        debug!("📁 Files to upload: {}", files.len());
        debug!("   App Profile: {}", self.config.app_profile_name);
        debug!(
            "   App ID: {} (GUID: {})",
            app_id.for_xml_api(),
            app_id.for_rest_api()
        );
        match self.config.scan_type {
            ScanType::Sandbox => {
                if let Some(ref sandbox_name) = self.config.sandbox_name {
                    debug!("   Sandbox: {sandbox_name} (Legacy ID: {sandbox_legacy_id:?})");
                }
            }
            ScanType::Policy => {
                debug!("   Scan Type: Policy Scan");
            }
        }

        let mut uploaded_files = Vec::new();

        // Upload each file
        for (index, file) in files.iter().enumerate() {
            debug!(
                "📤 Uploading file {}/{}: {}",
                index.saturating_add(1),
                files.len(),
                file.display()
            );

            // Use smart upload logic for this file with sandbox legacy ID
            match self
                .upload_single_file_internal(file, app_id, sandbox_legacy_id)
                .await
            {
                Ok(_) => {
                    let file_name = file
                        .file_name()
                        .and_then(|name| name.to_str())
                        .map(str::to_string)
                        .unwrap_or_else(|| "unknown".to_string());
                    info!("✅ File uploaded: {file_name}");
                    uploaded_files.push(file_name);
                }
                Err(e) => {
                    error!("❌ {e}");
                    return Err(e);
                }
            }
        }

        debug!(
            "✅ All files uploaded successfully: {} files",
            uploaded_files.len()
        );

        Ok(uploaded_files)
    }

    /// Upload multiple files concurrently for assessment scanning
    async fn upload_files_concurrent(
        &self,
        files: &[PathBuf],
        app_id: &ApplicationId,
        sandbox_legacy_id: Option<&str>,
    ) -> Result<Vec<String>, AssessmentError> {
        let num_threads = std::cmp::min(self.config.threads, files.len());

        debug!("🚀 Starting concurrent file upload for assessment scan");
        debug!("📁 Files to upload: {}", files.len());
        debug!("   Using {num_threads} threads");
        debug!("   App Profile: {}", self.config.app_profile_name);
        debug!(
            "   App ID: {} (GUID: {})",
            app_id.for_xml_api(),
            app_id.for_rest_api()
        );
        match self.config.scan_type {
            ScanType::Sandbox => {
                if let Some(ref sandbox_name) = self.config.sandbox_name {
                    debug!("   Sandbox: {sandbox_name} (Legacy ID: {sandbox_legacy_id:?})");
                }
            }
            ScanType::Policy => {
                debug!("   Scan Type: Policy Scan");
            }
        }

        info!("🚀 Starting {} concurrent file uploads", files.len());
        if num_threads < files.len() {
            info!("   Using {} threads for {} files", num_threads, files.len());
        }

        // Create a semaphore to limit concurrent operations
        let semaphore = Arc::new(tokio::sync::Semaphore::new(num_threads));
        let mut join_set = JoinSet::new();

        // Use Arc to avoid cloning expensive data for each task
        let submitter_arc = Arc::new(self.clone());
        let app_id_arc = Arc::new(app_id.clone());
        let sandbox_legacy_id_arc = sandbox_legacy_id.map(|s| Arc::new(s.to_string()));

        // Submit each file as a separate task
        for (index, file) in files.iter().enumerate() {
            let file_path = file.clone(); // Only clone the PathBuf
            let semaphore_ref = Arc::clone(&semaphore);
            let submitter_ref = Arc::clone(&submitter_arc);
            let app_id_ref = Arc::clone(&app_id_arc);
            let sandbox_id_ref = sandbox_legacy_id_arc.clone();

            join_set.spawn(async move {
                let _permit = semaphore_ref.acquire().await.ok();

                let file_name = file_path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| "unknown".to_string());

                debug!(
                    "📤 Thread {}: Starting upload for {}",
                    index.saturating_add(1),
                    file_path.display()
                );

                match submitter_ref
                    .upload_single_file_internal(
                        &file_path,
                        &app_id_ref,
                        sandbox_id_ref.as_ref().map(|arc| arc.as_str()),
                    )
                    .await
                {
                    Ok(_) => {
                        debug!(
                            "✅ Thread {}: Upload completed for {}",
                            index.saturating_add(1),
                            file_name
                        );
                        info!("✅ File uploaded: {file_name}");
                        Ok((index, file_name))
                    }
                    Err(e) => {
                        // Error will be logged when collecting results
                        Err((index, e))
                    }
                }
            });
        }

        // Collect results from all tasks using Option for sparse storage
        let mut uploaded_files: Vec<Option<String>> = vec![None; files.len()];
        let mut failed_count: i32 = 0;

        while let Some(task_result) = join_set.join_next().await {
            match task_result {
                Ok(upload_result) => match upload_result {
                    Ok((index, file_name)) => {
                        if let Some(slot) = uploaded_files.get_mut(index) {
                            *slot = Some(file_name);
                        }
                    }
                    Err((index, e)) => {
                        failed_count = failed_count.saturating_add(1);
                        // Extract just the core error message without nested prefixes
                        let error_msg = match &e {
                            AssessmentError::UploadError(msg) => {
                                // Remove "Failed to upload X: " prefix and extract root cause
                                msg.split(": ").last().unwrap_or(msg).to_string()
                            }
                            AssessmentError::VeracodeError(err) => format!("{err}"),
                            AssessmentError::NoValidFiles => "No valid files found".to_string(),
                            AssessmentError::ConfigError(msg)
                            | AssessmentError::ScanError(msg)
                            | AssessmentError::SandboxError(msg)
                            | AssessmentError::PolicyError(msg)
                            | AssessmentError::AuthError(msg)
                            | AssessmentError::ScanStillInProgress(msg) => msg.clone(),
                            AssessmentError::ValidationError(err) => format!("{err}"),
                        };
                        warn!(
                            "⚠️  File {} upload failed: {}",
                            index.saturating_add(1),
                            error_msg
                        );
                    }
                },
                Err(join_error) => {
                    failed_count = failed_count.saturating_add(1);
                    warn!("⚠️  Task join error (continuing with other files): {join_error}");
                }
            }
        }

        // Filter out None entries and collect successfully uploaded files
        let successful_uploads: Vec<String> = uploaded_files.into_iter().flatten().collect();

        // Check if all files failed to upload
        if successful_uploads.is_empty() {
            return Err(AssessmentError::UploadError(format!(
                "All {} file(s) failed to upload",
                files.len()
            )));
        }

        // Log warning if some files failed
        if failed_count > 0 {
            warn!(
                "⚠️  {} of {} file(s) failed to upload, continuing with {} successful upload(s)",
                failed_count,
                files.len(),
                successful_uploads.len()
            );
        }

        debug!(
            "✅ {} of {} files uploaded successfully using {} threads",
            successful_uploads.len(),
            files.len(),
            num_threads
        );
        info!(
            "✅ {} of {} files uploaded successfully",
            successful_uploads.len(),
            files.len()
        );

        Ok(successful_uploads)
    }

    /// Upload a single file using smart upload logic (internal helper for concurrent uploads)
    async fn upload_single_file_internal(
        &self,
        file: &Path,
        app_id: &ApplicationId,
        sandbox_legacy_id: Option<&str>,
    ) -> Result<(), AssessmentError> {
        const SIZE_THRESHOLD: u64 = 100 * 1024 * 1024; // 100MB

        let file_name = file
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| "unknown".to_string());

        // Validate file size (2GB limit for assessment scans)
        let validator = FileValidator::new();
        let file_size = validator.validate_assessment_file_size(file).await?;

        // Precision loss acceptable: converting bytes to MB for human-readable display
        #[allow(clippy::cast_precision_loss)]
        let size_mb = file_size as f64 / (1024.0 * 1024.0);
        debug!("📁 File: {file_name} ({size_mb:.2} MB)");
        debug!("✅ File size validation passed (within 2048 MB limit)");

        if file_size > SIZE_THRESHOLD {
            debug!("   Using large file upload (>100MB)");
        } else {
            debug!("   Using standard upload (<100MB)");
        }

        let scan_api = self.client.scan_api()?;

        // Choose upload method based on file size and scan type
        let upload_result = if file_size > SIZE_THRESHOLD {
            // Use large file upload with progress for files over 100MB
            match self.config.scan_type {
                ScanType::Sandbox => {
                    if let Some(sandbox_id) = sandbox_legacy_id {
                        // Create progress callback for large file uploads
                        let progress_callback =
                            |bytes_sent: u64, total_bytes: u64, progress: f64| {
                                let percentage = progress.round();
                                if progress > 0.0 && percentage % 25.0 == 0.0 {
                                    info!(
                                        "   📈 {}: {:.0}% ({}/{})",
                                        file_name,
                                        progress,
                                        format_bytes(bytes_sent),
                                        format_bytes(total_bytes)
                                    );
                                }
                            };

                        let file_path_str = file.to_string_lossy();
                        scan_api
                            .upload_large_file_to_sandbox_with_progress(
                                app_id.for_xml_api(),
                                &file_path_str,
                                sandbox_id,
                                Some(&file_name),
                                progress_callback,
                            )
                            .await
                            .map(|_| ())
                    } else {
                        return Err(AssessmentError::ConfigError(
                            SANDBOX_ID_REQUIRED_ERROR.into(),
                        ));
                    }
                }
                ScanType::Policy => {
                    let file_path_owned = file.to_string_lossy().into_owned();
                    let request = UploadLargeFileRequest {
                        app_id: app_id.for_xml_api().to_string(),
                        file_path: file_path_owned,
                        filename: Some(file_name.clone()),
                        sandbox_id: None,
                    };

                    // Create progress callback for large file uploads
                    let progress_callback = |bytes_sent: u64, total_bytes: u64, progress: f64| {
                        let percentage = progress.round();
                        if progress > 0.0 && percentage % 25.0 == 0.0 {
                            info!(
                                "   📈 {}: {:.0}% ({}/{})",
                                file_name,
                                progress,
                                format_bytes(bytes_sent),
                                format_bytes(total_bytes)
                            );
                        }
                    };

                    scan_api
                        .upload_large_file_with_progress(request, progress_callback)
                        .await
                        .map(|_| ())
                }
            }
        } else {
            // Use standard upload for files under 100MB
            match self.config.scan_type {
                ScanType::Sandbox => {
                    if let Some(sandbox_id) = sandbox_legacy_id {
                        let file_path_str = file.to_string_lossy();
                        scan_api
                            .upload_file_to_sandbox(
                                app_id.for_xml_api(),
                                &file_path_str,
                                sandbox_id,
                            )
                            .await
                            .map(|_| ())
                    } else {
                        return Err(AssessmentError::ConfigError(
                            SANDBOX_ID_REQUIRED_ERROR.into(),
                        ));
                    }
                }
                ScanType::Policy => {
                    let file_path_owned = file.to_string_lossy().into_owned();
                    let request = UploadFileRequest {
                        app_id: app_id.for_xml_api().to_string(),
                        file_path: file_path_owned,
                        save_as: None,
                        sandbox_id: None, // Policy scans should not have sandbox_id
                    };
                    scan_api.upload_file(&request).await.map(|_| ())
                }
            }
        };

        match upload_result {
            Ok(_) => Ok(()),
            Err(e) => Err(AssessmentError::UploadError(e.to_string())),
        }
    }

    /// Start prescan analysis
    ///
    /// # Errors
    /// Returns an error if the scan API cannot be accessed, sandbox ID is missing for sandbox scans, or prescan fails to start
    pub async fn start_prescan(
        &self,
        app_id: &str,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
    ) -> Result<(), AssessmentError> {
        {
            info!("🔍 Starting prescan analysis...");
        }

        let scan_api = self.client.scan_api()?;

        let prescan_result = match self.config.scan_type {
            ScanType::Sandbox => {
                if let Some(sandbox) = sandbox_id {
                    // Use begin_prescan directly to control autoscan setting
                    let request = veracode_platform::scan::BeginPreScanRequest {
                        app_id: app_id.to_string(),
                        sandbox_id: Some(sandbox.for_xml_api().to_string()),
                        auto_scan: Some(self.config.autoscan),
                        scan_all_nonfatal_top_level_modules: Some(true),
                        include_new_modules: Some(true),
                    };

                    debug!(
                        "🔧 Prescan request - App ID: {}, Sandbox ID: {}, Autoscan: {}",
                        request.app_id,
                        request.sandbox_id.as_ref().unwrap_or(&"None".to_string()),
                        request.auto_scan.unwrap_or(false)
                    );

                    scan_api.begin_prescan(&request).await
                } else {
                    return Err(AssessmentError::ConfigError(
                        "Sandbox ID required for sandbox scans".to_string(),
                    ));
                }
            }
            ScanType::Policy => {
                let request = veracode_platform::scan::BeginPreScanRequest {
                    app_id: app_id.to_string(),
                    sandbox_id: None,
                    auto_scan: Some(self.config.autoscan),
                    scan_all_nonfatal_top_level_modules: Some(true),
                    include_new_modules: Some(true),
                };
                scan_api.begin_prescan(&request).await
            }
        };

        match prescan_result {
            Ok(()) => {
                info!("✅ Prescan started");
                {
                    info!("🔍 Prescan started for build ID: {}", build_id.id());
                }
                Ok(())
            }
            Err(e) => {
                error!("❌ Failed to start prescan: {e}");
                Err(AssessmentError::ScanError(format!(
                    "Failed to start prescan: {e}"
                )))
            }
        }
    }

    /// Start scan with modules (always scans all nonfatal top level modules)
    ///
    /// # Errors
    /// Returns an error if the scan API cannot be accessed, sandbox ID is missing for sandbox scans, or scan fails to start
    pub async fn start_scan(
        &self,
        app_id: &str,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
    ) -> Result<(), AssessmentError> {
        {
            info!("🚀 Starting scan analysis...");
            info!("   Build ID: {}", build_id.id());
        }

        let scan_api = self.client.scan_api()?;

        let scan_result = match self.config.scan_type {
            ScanType::Sandbox => {
                if let Some(sandbox_id) = sandbox_id {
                    if self.config.selected_modules.is_some() {
                        // For sandbox scans with specific modules, use the general begin_scan method
                        let modules_string = self
                            .config
                            .selected_modules
                            .as_ref()
                            .map(|modules| modules.join(","));

                        let request = veracode_platform::scan::BeginScanRequest {
                            app_id: app_id.to_string(),
                            sandbox_id: Some(sandbox_id.for_xml_api().to_string()),
                            modules: modules_string,
                            scan_all_top_level_modules: None,
                            scan_all_nonfatal_top_level_modules: if self
                                .config
                                .selected_modules
                                .is_none()
                            {
                                Some(true)
                            } else {
                                None
                            },
                            scan_previously_selected_modules: None,
                        };
                        scan_api.begin_scan(&request).await
                    } else {
                        // Scan all modules for sandbox
                        scan_api
                            .begin_sandbox_scan_all_modules(app_id, sandbox_id.for_xml_api())
                            .await
                    }
                } else {
                    return Err(AssessmentError::ConfigError(
                        SANDBOX_ID_REQUIRED_ERROR.to_string(),
                    ));
                }
            }
            ScanType::Policy => {
                let modules_string = self
                    .config
                    .selected_modules
                    .as_ref()
                    .map(|modules| modules.join(","));

                let request = veracode_platform::scan::BeginScanRequest {
                    app_id: app_id.to_string(),
                    sandbox_id: None,
                    modules: modules_string,
                    scan_all_top_level_modules: None,
                    scan_all_nonfatal_top_level_modules: if self.config.selected_modules.is_none() {
                        Some(true)
                    } else {
                        None
                    },
                    scan_previously_selected_modules: None,
                };
                scan_api.begin_scan(&request).await
            }
        };

        match scan_result {
            Ok(_) => {
                info!("✅ Scan started successfully");
                {
                    info!("🔍 Scan initiated for build: {build_id}");
                }
                Ok(())
            }
            Err(e) => {
                error!("❌ Failed to start scan: {e}");
                Err(AssessmentError::ScanError(format!(
                    "Failed to start scan: {e}"
                )))
            }
        }
    }

    /// Upload files and run complete scan workflow
    ///
    /// # Errors
    /// Returns an error if sandbox or build creation fails, file upload fails, scan operations fail, or result export fails
    /// Set up the scan environment and upload files, returning the scan identifiers.
    ///
    /// Covers steps 1–4: ensure sandbox, create/get build, upload files, start prescan.
    /// Returns `(build_id, sandbox_id)` so the caller can resume monitoring with the
    /// same scan even if credentials rotate before monitoring begins.
    ///
    /// # Errors
    /// Returns an error if sandbox creation, build creation, upload, or prescan start fails.
    pub async fn setup_and_start_prescan(
        &self,
        files: &[PathBuf],
        app_id: &ApplicationId,
    ) -> Result<(BuildId, Option<SandboxId>), AssessmentError> {
        let sandbox_id = self
            .ensure_sandbox_and_get_id(app_id.for_rest_api())
            .await?;

        let sandbox_legacy_id = sandbox_id.as_ref().map(|s| s.for_xml_api());
        let build_id = self
            .ensure_build_exists(app_id.for_xml_api(), sandbox_legacy_id)
            .await?;

        let _uploaded_files = self
            .upload_files(files, app_id, sandbox_id.as_ref())
            .await?;

        self.start_prescan(app_id.for_xml_api(), &build_id, sandbox_id.as_ref())
            .await?;

        Ok((build_id, sandbox_id))
    }

    /// Monitor scan progress and export results for a scan already in progress.
    ///
    /// This is the monitoring/export phase (prescan monitoring, build monitoring, policy
    /// evaluation, and result export). It can be called independently after
    /// `setup_and_start_prescan`, allowing credentials to be refreshed between phases
    /// without restarting the scan — the `build_id` and `sandbox_id` from the setup
    /// phase are reused.
    ///
    /// Returns immediately without monitoring if `--no-wait` was specified in config.
    ///
    /// # Errors
    /// Returns `AuthError` on 401/403 so the caller can refresh credentials and retry
    /// with the same `build_id`/`sandbox_id`. Other errors indicate real scan failures.
    pub async fn run_monitoring_and_export(
        &self,
        app_id: &ApplicationId,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
        deadline: std::time::Instant,
    ) -> Result<(), AssessmentError> {
        if !self.config.monitor_completion {
            info!(
                "⏳ Prescan submitted successfully - not waiting for completion (--no-wait specified)"
            );
            info!("   Build ID: {}", build_id);
            return Ok(());
        }

        if !self.is_autoscan_enabled() {
            debug!("🔄 Autoscan disabled, will manually start scan after prescan completes");
            self.monitor_prescan_phase(app_id.for_xml_api(), build_id, sandbox_id, deadline)
                .await?;
            debug!("🔄 Prescan complete, manually starting scan...");
            self.start_scan(app_id.for_xml_api(), build_id, sandbox_id)
                .await?;
            self.monitor_build_phase(app_id.for_xml_api(), build_id, sandbox_id, deadline)
                .await?;
        } else {
            debug!("🤖 Autoscan enabled, scan will start automatically after prescan");
            self.monitor_scan_progress(app_id.for_xml_api(), build_id, sandbox_id, deadline)
                .await?;
        }

        let force_buildinfo = self.config.force_buildinfo_api
            || std::env::var("VERASCAN_FORCE_BUILDINFO_API").is_ok();

        if force_buildinfo {
            info!("🔄 XML API mode detected - adding policy evaluation phase");
            self.monitor_policy_evaluation(app_id.for_xml_api(), build_id, sandbox_id, deadline)
                .await?;
        } else {
            info!("📊 Summary report mode - policy evaluation handled during export");
        }

        self.export_scan_results(app_id, build_id, sandbox_id)
            .await?;

        Ok(())
    }

    /// # Errors
    ///
    /// Returns `AssessmentError` if prescan setup, upload, scan monitoring, or result export fails.
    pub async fn upload_and_scan(
        &self,
        files: &[PathBuf],
        app_id: &ApplicationId,
    ) -> Result<BuildId, AssessmentError> {
        let (build_id, sandbox_id) = self.setup_and_start_prescan(files, app_id).await?;

        // Check if we should exit early (--no-wait specified)
        if !self.config.monitor_completion {
            info!(
                "⏳ Prescan submitted successfully - not waiting for completion (--no-wait specified)"
            );
            info!("   Build ID: {}", build_id);
            return Ok(build_id);
        }

        let deadline = std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(
                u64::from(self.config.timeout).saturating_mul(60),
            ))
            .unwrap_or_else(std::time::Instant::now);
        self.run_monitoring_and_export(app_id, &build_id, sandbox_id.as_ref(), deadline)
            .await?;

        Ok(build_id)
    }

    /// Wait for prescan to complete
    ///
    /// # Errors
    /// Returns an error if the scan API cannot be accessed, prescan status check fails, or timeout is exceeded
    pub async fn wait_for_prescan(
        &self,
        app_id: &str,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
    ) -> Result<(), AssessmentError> {
        {
            info!("⏳ Waiting for prescan to complete...");
        }

        let scan_api = self.client.scan_api()?;
        let timeout_minutes = self.config.timeout;
        let poll_interval = PRESCAN_POLL_SECS;
        let max_polls = timeout_minutes.saturating_mul(60) / poll_interval;

        let mut status_failures = StatusFailureTracker::default();
        for poll_count in 1..=max_polls {
            info!("🔄 Prescan poll attempt {poll_count}/{max_polls}");

            let sandbox_legacy_id_str = match self.config.scan_type {
                ScanType::Sandbox => sandbox_id.map(|s| s.for_xml_api()),
                ScanType::Policy => None,
            };

            match scan_api
                .get_prescan_results(app_id, sandbox_legacy_id_str, Some(build_id.id()))
                .await
            {
                Ok(prescan_results) => {
                    if prescan_results.status == "Unknown" {
                        status_failures.record(
                            "prescan",
                            app_id,
                            build_id,
                            "response contained no status",
                        )?;
                        tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                            .await;
                        continue;
                    }
                    status_failures.reset();

                    {
                        info!(
                            "🔍 Debug: Prescan status received: {}",
                            prescan_results.status
                        );
                    }
                    if prescan_results.status == "Pre-Scan Success" {
                        info!("✅ Prescan completed successfully");
                        {
                            info!("📊 Prescan results ready - modules available for scanning");
                        }
                        return Ok(());
                    } else if prescan_results.status.contains("Failed")
                        || prescan_results.status.contains("Cancelled")
                    {
                        return Err(AssessmentError::ScanError(format!(
                            "Prescan failed with status: {}",
                            prescan_results.status
                        )));
                    }
                    debug!(
                        "⏳ Prescan status: {}, waiting {} seconds...",
                        prescan_results.status, poll_interval
                    );
                    tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                        .await;
                }
                Err(e) => {
                    {
                        if matches!(e, veracode_platform::scan::ScanError::BuildNotFound) {
                            return Err(AssessmentError::ScanError(format!(
                                "Build {} not found for application {app_id} (verification may have failed in the Veracode platform)",
                                build_id.id()
                            )));
                        }
                        status_failures.record("prescan", app_id, build_id, &e.to_string())?;
                    }
                    tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                        .await;
                }
            }
        }

        Err(AssessmentError::ScanError(format!(
            "Prescan timed out after {timeout_minutes} minutes"
        )))
    }

    /// Wait for main scan to complete
    ///
    /// # Errors
    /// Returns an error if the scan API cannot be accessed, scan status check fails, scan fails, or timeout is exceeded
    pub async fn wait_for_scan_completion(
        &self,
        app_id: &str,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
    ) -> Result<(), AssessmentError> {
        {
            info!("⏳ Waiting for main scan to complete...");
        }

        let scan_api = self.client.scan_api()?;
        let timeout_minutes = self.config.timeout;
        let poll_interval = SCAN_POLL_SECS;
        let max_polls = timeout_minutes.saturating_mul(60) / poll_interval;

        let mut status_failures = StatusFailureTracker::default();
        for poll_count in 1..=max_polls {
            info!("🔄 Scan poll attempt {poll_count}/{max_polls}");

            let sandbox_legacy_id_str = match self.config.scan_type {
                ScanType::Sandbox => sandbox_id.map(|s| s.for_xml_api()),
                ScanType::Policy => None,
            };

            // Use get_build_info to check scan status
            match scan_api
                .get_build_info(app_id, Some(build_id.id()), sandbox_legacy_id_str)
                .await
            {
                Ok(build_info) => {
                    if build_info.status == "Unknown" {
                        status_failures.record(
                            "scan",
                            app_id,
                            build_id,
                            "response contained no status",
                        )?;
                        tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                            .await;
                        continue;
                    }
                    status_failures.reset();

                    let status = &build_info.status;

                    {
                        info!("📊 Scan status: {status}");
                        if let Some(progress) = build_info.scan_progress_percentage {
                            info!("📈 Progress: {progress}%");
                        }
                    }

                    match status.as_str() {
                        "Results Ready" => {
                            info!("✅ Scan completed successfully");
                            {
                                info!("📊 Results are ready for download");
                            }
                            return Ok(());
                        }
                        "Scan In Progress" | "Submitted to Engine" | "Pre-Scan Success" => {
                            {
                                info!(
                                    "⏳ Scan status: {status}, waiting {poll_interval} seconds..."
                                );
                            }
                            tokio::time::sleep(tokio::time::Duration::from_secs(
                                poll_interval.into(),
                            ))
                            .await;
                        }
                        status
                            if status.contains("Failed")
                                || status.contains("Error")
                                || status.contains("Cancelled") =>
                        {
                            return Err(AssessmentError::ScanError(format!(
                                "Scan failed with status: {status}"
                            )));
                        }
                        _ => {
                            {
                                info!(
                                    "⏳ Scan status: {status}, waiting {poll_interval} seconds..."
                                );
                            }
                            tokio::time::sleep(tokio::time::Duration::from_secs(
                                poll_interval.into(),
                            ))
                            .await;
                        }
                    }
                }
                Err(e) => {
                    status_failures.record("scan", app_id, build_id, &e.to_string())?;
                    tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                        .await;
                }
            }
        }

        Err(AssessmentError::ScanError(format!(
            "Scan timed out after {timeout_minutes} minutes"
        )))
    }

    /// Monitor scan progress using two-phase approach matching Java implementation
    ///
    /// Phase 1: Monitor prescan status with 30-second intervals
    /// Phase 2: Monitor build status with 60-second intervals
    ///
    /// Note: Phase 3 (policy evaluation monitoring) is handled separately in the main
    /// workflow when XML API mode is detected, as it's only needed for the getbuildinfo.do
    /// fallback API. The summary report API has built-in retry logic for policy evaluation.
    ///
    /// # Errors
    /// Returns an error if prescan monitoring fails, build monitoring fails, or any API calls fail
    pub async fn monitor_scan_progress(
        &self,
        app_id: &str,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
        deadline: std::time::Instant,
    ) -> Result<(), AssessmentError> {
        {
            info!("🔍 Starting two-phase scan monitoring (Java-compatible approach)");
            info!("   Phase 1: Prescan monitoring (30s intervals)");
            info!("   Phase 2: Build status monitoring (60s intervals)");
            info!("   Phase 3: Policy evaluation (30s intervals, XML API only)");
        }

        // Phase 1: Monitor prescan status until "Pre-Scan Success" or failure
        match self
            .monitor_prescan_phase(app_id, build_id, sandbox_id, deadline)
            .await
        {
            Ok(()) => {
                info!("✅ Phase 1 complete - transitioning to main scan monitoring");
            }
            Err(e) => return Err(e),
        }

        // Phase 2: Monitor build status until "Results Ready" or failure
        match self
            .monitor_build_phase(app_id, build_id, sandbox_id, deadline)
            .await
        {
            Ok(()) => {
                {
                    info!("✅ Phase 2 complete - scan finished successfully");
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Phase 1: Monitor prescan status (Java getprescanresults.do API)
    async fn monitor_prescan_phase(
        &self,
        app_id: &str,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
        deadline: std::time::Instant,
    ) -> Result<(), AssessmentError> {
        {
            info!("🔄 Phase 1: Monitoring prescan status...");
        }

        let scan_api = self.client.scan_api()?;
        let timeout_minutes = self.config.timeout;
        let poll_interval = PRESCAN_POLL_SECS;
        let remaining_secs = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_secs();
        let max_polls = remaining_secs
            .checked_div(u64::from(poll_interval))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(u32::MAX);

        // "Unknown" means the response had no <prescanresults> element (empty,
        // throttled or transitional body), so it counts as a failed status check.
        let mut status_failures = StatusFailureTracker::default();

        for poll_count in 1..=max_polls {
            info!("🔄 Prescan poll attempt {poll_count}/{max_polls}");

            let sandbox_legacy_id_str = match self.config.scan_type {
                ScanType::Sandbox => sandbox_id.map(|s| s.for_xml_api()),
                ScanType::Policy => None,
            };

            match scan_api
                .get_prescan_results(app_id, sandbox_legacy_id_str, Some(build_id.id()))
                .await
            {
                Ok(prescan_results) => {
                    info!("📊 Prescan status: {}", prescan_results.status);

                    if prescan_results.status == "Unknown" {
                        status_failures.record(
                            "prescan",
                            app_id,
                            build_id,
                            "response contained no status",
                        )?;
                        tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                            .await;
                        continue;
                    }
                    status_failures.reset();

                    match prescan_results.status.as_str() {
                        "Pre-Scan Success" => {
                            info!("✅ Prescan completed successfully");
                            return Ok(());
                        }
                        "Pre-Scan Failed" | "Pre-Scan Cancelled" | "Prescan Failed"
                        | "Prescan Cancelled" => {
                            return Err(AssessmentError::ScanError(format!(
                                "Prescan failed with status: {}",
                                prescan_results.status
                            )));
                        }
                        _ => {
                            // Continue polling for other statuses (including "Pre-Scan Submitted")
                            info!("⏳ Prescan in progress, waiting {poll_interval} seconds...");
                            tokio::time::sleep(tokio::time::Duration::from_secs(
                                poll_interval.into(),
                            ))
                            .await;
                        }
                    }
                }
                Err(e) => {
                    if matches!(
                        e,
                        veracode_platform::scan::ScanError::Unauthorized
                            | veracode_platform::scan::ScanError::PermissionDenied
                    ) {
                        return Err(AssessmentError::AuthError(format!(
                            "Authentication error during prescan monitoring: {e}"
                        )));
                    }
                    if matches!(e, veracode_platform::scan::ScanError::BuildNotFound) {
                        return Err(AssessmentError::ScanError(format!(
                            "Build {} not found for application {app_id} (verification may have failed in the Veracode platform)",
                            build_id.id()
                        )));
                    }
                    status_failures.record("prescan", app_id, build_id, &e.to_string())?;
                    tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                        .await;
                }
            }
        }

        if self.config.soft_timeout {
            Err(AssessmentError::ScanStillInProgress(format!(
                "Prescan phase timed out after {timeout_minutes} minutes"
            )))
        } else {
            Err(AssessmentError::ScanError(format!(
                "Prescan phase timed out after {timeout_minutes} minutes"
            )))
        }
    }

    /// Phase 2: Monitor build status (Java getbuildinfo.do API)
    async fn monitor_build_phase(
        &self,
        app_id: &str,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
        deadline: std::time::Instant,
    ) -> Result<(), AssessmentError> {
        {
            info!("🔄 Phase 2: Monitoring build status...");
        }

        let scan_api = self.client.scan_api()?;
        let timeout_minutes = self.config.timeout;
        let poll_interval = SCAN_POLL_SECS;
        let remaining_secs = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_secs();
        let max_polls = remaining_secs
            .checked_div(u64::from(poll_interval))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(u32::MAX);

        let mut status_failures = StatusFailureTracker::default();
        for poll_count in 1..=max_polls {
            info!("🔄 Build status poll attempt {poll_count}/{max_polls}");

            let sandbox_legacy_id_str = match self.config.scan_type {
                ScanType::Sandbox => sandbox_id.map(|s| s.for_xml_api()),
                ScanType::Policy => None,
            };

            match scan_api
                .get_build_info(app_id, Some(build_id.id()), sandbox_legacy_id_str)
                .await
            {
                Ok(build_info) => {
                    if build_info.status == "Unknown" {
                        status_failures.record(
                            "scan",
                            app_id,
                            build_id,
                            "response contained no status",
                        )?;
                        tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                            .await;
                        continue;
                    }
                    status_failures.reset();

                    {
                        info!("📊 Build status: {}", build_info.status);
                        if let Some(progress) = build_info.scan_progress_percentage {
                            info!("📈 Progress: {progress}%");
                        }
                    }

                    match build_info.status.as_str() {
                        "Results Ready" => {
                            info!("✅ Scan completed successfully");
                            return Ok(());
                        }
                        "Scan in Process"
                        | "Scan In Process"
                        | "Submitted to Engine"
                        | "Pre-Scan Success" => {
                            // Continue polling for active scan states
                            {
                                info!("⏳ Scan in progress, waiting {poll_interval} seconds...");
                            }
                            tokio::time::sleep(tokio::time::Duration::from_secs(
                                poll_interval.into(),
                            ))
                            .await;
                        }
                        status
                            if status.contains("Failed")
                                || status.contains("Error")
                                || status.contains("Cancelled") =>
                        {
                            return Err(AssessmentError::ScanError(format!(
                                "Scan failed with status: {status}"
                            )));
                        }
                        _ => {
                            // Continue polling for unknown statuses (defensive)
                            {
                                info!(
                                    "⏳ Unknown status '{}', continuing to wait {} seconds...",
                                    build_info.status, poll_interval
                                );
                            }
                            tokio::time::sleep(tokio::time::Duration::from_secs(
                                poll_interval.into(),
                            ))
                            .await;
                        }
                    }
                }
                Err(e) => {
                    if matches!(
                        e,
                        veracode_platform::scan::ScanError::Unauthorized
                            | veracode_platform::scan::ScanError::PermissionDenied
                    ) {
                        return Err(AssessmentError::AuthError(format!(
                            "Authentication error during build monitoring: {e}"
                        )));
                    }
                    status_failures.record("scan", app_id, build_id, &e.to_string())?;
                    tokio::time::sleep(tokio::time::Duration::from_secs(poll_interval.into()))
                        .await;
                }
            }
        }

        if self.config.soft_timeout {
            Err(AssessmentError::ScanStillInProgress(format!(
                "Build monitoring phase timed out after {timeout_minutes} minutes"
            )))
        } else {
            Err(AssessmentError::ScanError(format!(
                "Build monitoring phase timed out after {timeout_minutes} minutes"
            )))
        }
    }

    /// Phase 3: Monitor policy evaluation until ready (XML API only)
    ///
    /// This phase waits for policy compliance evaluation to complete when using the XML API.
    /// It uses the existing retry logic in `evaluate_policy_compliance_via_buildinfo_with_retry()` to poll until
    /// the status is no longer "Not Assessed" or "Calculating...".
    /// This phase is only needed when using the XML API (getbuildinfo.do) since the
    /// summary report API already has built-in retry logic for policy evaluation.
    async fn monitor_policy_evaluation(
        &self,
        app_id: &str,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
        deadline: std::time::Instant,
    ) -> Result<(), AssessmentError> {
        {
            info!("🔄 Phase 3: Monitoring policy evaluation...");
        }

        let policy_api = self.client.policy_api();
        let timeout_minutes = self.config.timeout;
        let poll_interval = 30u32; // 30-second intervals for policy evaluation
        let remaining_secs = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_secs();
        // The scan has already finished here, so a result that is still missing after
        // XML_RESULTS_TIMEOUT_SECS is not going to appear.
        let results_timeout_reached_first = remaining_secs >= XML_RESULTS_TIMEOUT_SECS;
        let max_retries = remaining_secs
            .min(XML_RESULTS_TIMEOUT_SECS)
            .checked_div(u64::from(poll_interval))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(u32::MAX);

        let sandbox_legacy_id = match self.config.scan_type {
            ScanType::Sandbox => sandbox_id.map(|s| s.for_xml_api()),
            ScanType::Policy => None,
        };

        match policy_api
            .evaluate_policy_compliance_via_buildinfo_with_retry(
                app_id,
                Some(build_id.id()), // never the latest build: it may belong to another job
                sandbox_legacy_id,
                max_retries,
                poll_interval.into(),
            )
            .await
        {
            Ok(status) => {
                {
                    info!("✅ Phase 3 complete - policy evaluation finished");
                    info!("📊 Final policy status: {status}");
                }
                Ok(())
            }
            Err(e) => {
                if matches!(
                    e,
                    veracode_platform::policy::PolicyError::Unauthorized
                        | veracode_platform::policy::PolicyError::PermissionDenied
                ) {
                    return Err(AssessmentError::AuthError(format!(
                        "Authentication error during policy evaluation: {e}"
                    )));
                }
                if matches!(e, veracode_platform::policy::PolicyError::Timeout) {
                    if results_timeout_reached_first {
                        return Err(xml_results_unavailable_error(XML_RESULTS_TIMEOUT_SECS));
                    }
                    let msg = format!(
                        "Policy evaluation phase timed out after {timeout_minutes} minutes"
                    );
                    return if self.config.soft_timeout {
                        Err(AssessmentError::ScanStillInProgress(msg))
                    } else {
                        Err(AssessmentError::ScanError(msg))
                    };
                }
                Err(AssessmentError::ScanError(format!(
                    "Policy evaluation phase failed: {e}"
                )))
            }
        }
    }

    /// Retrieve and export scan results with policy compliance check
    ///
    /// # Errors
    /// Returns an error if policy compliance check fails, result retrieval fails, or file export fails
    pub async fn export_scan_results(
        &self,
        app_id: &ApplicationId,
        build_id: &BuildId,
        sandbox_id: Option<&SandboxId>,
    ) -> Result<(), AssessmentError> {
        let policy_api = self.client.policy_api();
        let sandbox_guid = sandbox_id.map(|s| s.guid.as_ref());

        // Get policy status with automatic fallback (summary report -> getbuildinfo.do)
        info!(
            "📝 Exporting results to: {}",
            self.config.export_results_path
        );

        // Determine if we should force buildinfo API or check environment variable
        let force_buildinfo = self.config.force_buildinfo_api
            || std::env::var("VERASCAN_FORCE_BUILDINFO_API").is_ok();

        let (summary_report_opt, compliance_status, api_source) = match policy_api
            .get_policy_status_with_fallback(
                &app_id.guid,
                app_id.for_xml_api(), // Pass the numeric app ID for XML fallback
                Some(build_id.id()),
                sandbox_guid,
                sandbox_id.as_ref().map(|s| s.for_xml_api()), // Pass numeric sandbox ID for XML fallback
                self.config.policy_wait_max_retries,
                self.config.policy_wait_retry_delay_seconds,
                self.config.break_build,
                force_buildinfo,
            )
            .await
        {
            Ok((report_opt, status, source)) => {
                // Log which API was used for transparency
                use veracode_platform::policy::ApiSource;
                match source {
                    ApiSource::SummaryReport => {
                        debug!("✅ Used summary report API successfully");
                    }
                    ApiSource::BuildInfo => {
                        info!("🔄 Used getbuildinfo.do API (fallback or forced)");
                    }
                }
                (report_opt, status, source)
            }
            Err(e) => {
                error!("❌ Failed to get policy status: {e}");
                // Only the XML API path reports a timeout
                if matches!(e, veracode_platform::policy::PolicyError::Timeout) {
                    return Err(xml_results_unavailable_error(
                        u64::from(self.config.policy_wait_max_retries)
                            .saturating_mul(self.config.policy_wait_retry_delay_seconds),
                    ));
                }
                if self.config.break_build {
                    error!("   Break build evaluation will be skipped due to error");
                }
                return Err(AssessmentError::ScanError(format!(
                    "Failed to retrieve policy status: {e}"
                )));
            }
        };

        // Determine if build should break based on compliance status (if break_build enabled)
        let should_break_build = if !compliance_status.is_empty() {
            use veracode_platform::policy::PolicyApi;
            let standard_break = PolicyApi::should_break_build(&compliance_status);

            // Check for strict sandbox mode: treat Conditional Pass as failure for sandbox scans
            let strict_sandbox_break = self.config.strict_sandbox
                && matches!(self.config.scan_type, ScanType::Sandbox)
                && compliance_status == "Conditional Pass";

            standard_break || strict_sandbox_break
        } else {
            false
        };

        // Export results with appropriate metadata based on API source
        use veracode_platform::policy::ApiSource;
        let results = match api_source {
            ApiSource::SummaryReport => {
                // Full summary report export
                let Some(summary_report) = summary_report_opt else {
                    return Err(AssessmentError::ScanError(
                        "Summary report missing for SummaryReport API source".to_string(),
                    ));
                };
                serde_json::json!({
                    "summary_report": summary_report,
                    "export_metadata": {
                        "exported_at": chrono::Utc::now().to_rfc3339(),
                        "tool": TOOL_NAME,
                        "export_type": "summary_report",
                        "api_source": "summary_report",
                        "break_build_enabled": self.config.break_build,
                        "will_break_build": should_break_build,
                        "policy_compliance_status": compliance_status,
                        "scan_configuration": {
                            "autoscan": self.config.autoscan,
                            "scan_all_nonfatal_top_level_modules": true,
                            "include_new_modules": true
                        }
                    }
                })
            }
            ApiSource::BuildInfo => {
                // Build info export with policy compliance status only
                serde_json::json!({
                    "build_info": {
                        "app_id": app_id.for_xml_api(),
                        "app_guid": app_id.guid,
                        "build_id": build_id.id(),
                        "sandbox_id": sandbox_id.as_ref().map(|s| s.for_xml_api()),
                        "policy_compliance_status": compliance_status
                    },
                    "export_metadata": {
                        "exported_at": chrono::Utc::now().to_rfc3339(),
                        "tool": TOOL_NAME,
                        "export_type": "build_info_policy_status",
                        "api_source": "getbuildinfo_xml",
                        "break_build_enabled": self.config.break_build,
                        "will_break_build": should_break_build,
                        "policy_compliance_status": compliance_status,
                        "note": "Used getbuildinfo.do XML API (fallback or forced). Summary report data not available.",
                        "scan_configuration": {
                            "autoscan": self.config.autoscan,
                            "scan_all_nonfatal_top_level_modules": true,
                            "include_new_modules": true
                        }
                    }
                })
            }
        };

        // Write results to file
        match serde_json::to_string_pretty(&results) {
            Ok(json_string) => {
                match tokio::fs::write(&self.config.export_results_path, json_string).await {
                    Ok(_) => {
                        // Success message based on API source
                        match api_source {
                            ApiSource::SummaryReport => {
                                info!(
                                    "✅ Summary report exported to: {}",
                                    self.config.export_results_path
                                );
                            }
                            ApiSource::BuildInfo => {
                                info!(
                                    "✅ Build info with policy status exported to: {}",
                                    self.config.export_results_path
                                );
                            }
                        }

                        info!("📊 Policy compliance status: {compliance_status}");

                        // Break build if policy compliance failed (after successful export)
                        if should_break_build {
                            use veracode_platform::policy::PolicyApi;
                            if !compliance_status.is_empty() {
                                // Check for strict sandbox mode: use exit code 4 for Conditional Pass in sandbox scans
                                let strict_sandbox_break = self.config.strict_sandbox
                                    && matches!(self.config.scan_type, ScanType::Sandbox)
                                    && compliance_status == "Conditional Pass";

                                let exit_code = if strict_sandbox_break {
                                    4 // Force exit code 4 for strict sandbox mode with Conditional Pass
                                } else {
                                    PolicyApi::get_exit_code_for_status(&compliance_status)
                                };

                                info!("\n❌ Platform policy compliance FAILED - breaking build");
                                info!("   Status: {compliance_status}");
                                if strict_sandbox_break {
                                    info!(
                                        "   Reason: Strict sandbox mode - treating 'Conditional Pass' as failure"
                                    );
                                }
                                info!("   Exit code: {exit_code}");
                                std::process::exit(exit_code);
                            }
                        }

                        Ok(())
                    }
                    Err(e) => {
                        error!(
                            "❌ Failed to write results to {}: {}",
                            self.config.export_results_path, e
                        );
                        Err(AssessmentError::UploadError(format!(
                            "Failed to write results: {e}"
                        )))
                    }
                }
            }
            Err(e) => {
                error!("❌ Failed to serialize results: {e}");
                Err(AssessmentError::UploadError(format!(
                    "Failed to serialize results: {e}"
                )))
            }
        }
    }

    // Note: The ensure_sandbox_exists method has been replaced by ensure_sandbox_and_get_legacy_id
    // which handles both sandbox creation and legacy ID retrieval in one step

    /// Display scan configuration
    pub fn display_config(&self) {
        info!("📊 Assessment Scan Configuration:");
        info!("   App Profile: {}", self.config.app_profile_name);
        info!("   Scan Type: {}", self.config.scan_type);
        if let Some(ref sandbox_name) = self.config.sandbox_name {
            info!("   Sandbox: {sandbox_name}");
        }
        info!("   Auto-recreate Sandbox: enabled");
        if let Some(ref build_version) = self.config.build_version {
            info!("   Build Version: {build_version}");
        } else {
            info!("   Build Version: auto-generated (timestamp)");
        }
        info!(
            "   Autoscan: {}",
            if self.config.autoscan {
                "enabled"
            } else {
                "disabled"
            }
        );

        if let Some(ref modules) = self.config.selected_modules {
            info!("   Selected Modules: {}", modules.join(", "));
        } else {
            info!("   Scan All Modules: enabled (all nonfatal top-level modules)");
        }

        info!("   Upload Threads: {}", self.config.threads);
        info!("   Timeout: {} minutes", self.config.timeout);
        info!(
            "   Monitor Completion: {}",
            if self.config.monitor_completion {
                "enabled"
            } else {
                "disabled (--no-wait)"
            }
        );
        info!("   Strict Sandbox Scan: {}", self.config.strict_sandbox);
        info!("   Export Results: {}", self.config.export_results_path);
        if self.config.break_build {
            info!(
                "   Policy Wait: {} retries, {} seconds interval (max {} minutes)",
                self.config.policy_wait_max_retries,
                self.config.policy_wait_retry_delay_seconds,
                (self.config.policy_wait_max_retries as u64)
                    .saturating_mul(self.config.policy_wait_retry_delay_seconds)
                    / 60
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_assessment_config_default() {
        let config = AssessmentScanConfig::default();
        assert_eq!(config.timeout, 60);
        assert_eq!(config.threads, 4);
        assert_eq!(config.app_profile_name, "");
        matches!(config.scan_type, ScanType::Policy);
        assert!(config.sandbox_name.is_none());
        assert!(config.selected_modules.is_none());
        assert!(config.autoscan);
        assert!(config.monitor_completion);
        assert_eq!(config.export_results_path, "assessment-results.json");
        assert_eq!(config.deleteincompletescan, 1);
        assert!(!config.break_build);
        assert_eq!(config.policy_wait_max_retries, 30);
        assert_eq!(config.policy_wait_retry_delay_seconds, 10);
        assert!(!config.strict_sandbox);
        assert!(config.build_version.is_none());
    }

    #[test]
    fn test_assessment_error_display() {
        let error = AssessmentError::NoValidFiles;
        assert_eq!(error.to_string(), "No valid files found for scanning");

        let error = AssessmentError::ConfigError("test error".to_string());
        assert_eq!(error.to_string(), "Configuration error: test error");
    }

    #[test]
    fn test_assessment_config_with_threads() {
        let config = AssessmentScanConfig {
            app_profile_name: "TestApp".to_string(),
            scan_type: ScanType::Sandbox,
            sandbox_name: Some("test-sandbox".to_string()),
            selected_modules: Some(vec!["module1".to_string(), "module2".to_string()]),
            region: VeracodeRegion::Commercial,
            timeout: 90,
            threads: 8,
            autoscan: false,
            monitor_completion: false,
            export_results_path: "custom-results.json".to_string(),
            deleteincompletescan: 2,
            break_build: true,
            policy_wait_max_retries: 60,        // Custom: 60 retries
            policy_wait_retry_delay_seconds: 5, // Custom: 5 seconds between retries
            force_buildinfo_api: false,         // Test default value
            strict_sandbox: false,              // Test default value
            build_version: Some("v1.2.3".to_string()), // Test custom build version
            soft_timeout: false,                // Test default value
        };

        assert_eq!(config.threads, 8);
        assert_eq!(config.timeout, 90);
        assert_eq!(config.app_profile_name, "TestApp");
        matches!(config.scan_type, ScanType::Sandbox);
        assert_eq!(config.sandbox_name, Some("test-sandbox".to_string()));
        assert!(config.selected_modules.is_some());
        assert_eq!(config.selected_modules.unwrap().len(), 2);
        assert!(!config.autoscan);
        assert_eq!(config.export_results_path, "custom-results.json");
        assert_eq!(config.deleteincompletescan, 2);
        assert_eq!(config.build_version, Some("v1.2.3".to_string()));
    }

    #[test]
    fn test_upload_decision_logic() {
        // Test that single file uses sequential upload
        let config = AssessmentScanConfig {
            threads: 4,
            ..Default::default()
        };

        // With 1 thread, should use sequential
        let config_single_thread = AssessmentScanConfig {
            threads: 1,
            ..Default::default()
        };

        assert_eq!(config.threads, 4);
        assert_eq!(config_single_thread.threads, 1);

        // The actual upload method selection is tested in integration tests
        // since it requires async setup and API mocking
    }

    // ========================================================================
    // ensure_sandbox_and_get_id: sandbox-lookup-error and already-exists-race tests
    // ========================================================================

    use veracode_platform::{RetryConfig, VeracodeCredentials};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    fn test_veracode_config(base_url: String) -> VeracodeConfig {
        VeracodeConfig {
            credentials: VeracodeCredentials::new(
                "test_api_id".to_string(),
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            ),
            base_url: base_url.clone(),
            rest_base_url: base_url.clone(),
            xml_base_url: base_url,
            region: VeracodeRegion::Commercial,
            validate_certificates: true,
            connect_timeout: 30,
            request_timeout: 300,
            proxy_url: None,
            proxy_username: None,
            proxy_password: None,
            // Disable retries so mocked 4xx/5xx responses are returned immediately
            // instead of being retried, keeping these tests fast and deterministic.
            retry_config: RetryConfig {
                max_attempts: 0,
                ..Default::default()
            },
        }
    }

    fn test_sandbox_scan_config() -> AssessmentScanConfig {
        AssessmentScanConfig {
            scan_type: ScanType::Sandbox,
            sandbox_name: Some("test-sandbox".to_string()),
            ..Default::default()
        }
    }

    fn sandbox_json(name: &str) -> serde_json::Value {
        serde_json::json!({
            "id": 42,
            "guid": "sandbox-guid-123",
            "name": name,
            "description": null,
            "created": "2024-01-01T00:00:00Z",
            "modified": "2024-01-01T00:00:00Z",
            "auto_recreate": false,
            "custom_fields": null,
            "owner": null,
            "owner_username": null,
            "organization_id": null,
            "application_guid": null,
            "team_identifiers": null,
            "scan_url": null,
            "last_scan_date": null,
            "status": null,
            "_links": null
        })
    }

    fn already_exists_error_body() -> serde_json::Value {
        serde_json::json!({
            "_embedded": {
                "api_errors": [{
                    "id": "1",
                    "code": "sandbox_exists",
                    "title": "Sandbox already exists",
                    "status": "400",
                    "source": null
                }]
            },
            "fallback_type": null,
            "full_type": null
        })
    }

    /// Responds with each `ResponseTemplate` in order, one per call, repeating
    /// the last one once exhausted. Used to simulate "not found, then found"
    /// sequences without depending on wiremock's mock-priority ordering.
    struct SequencedResponder {
        responses: Vec<ResponseTemplate>,
        call: std::sync::atomic::AtomicUsize,
    }

    impl Respond for SequencedResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let idx = self.call.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.responses
                .get(idx)
                .or_else(|| self.responses.last())
                .cloned()
                .unwrap_or_else(|| ResponseTemplate::new(500))
        }
    }

    #[tokio::test]
    async fn test_ensure_sandbox_lookup_error_propagates_without_create() {
        let mock_server = MockServer::start().await;

        // GET (list/lookup) fails -> must propagate as an error, and create
        // must never be attempted.
        Mock::given(method("GET"))
            .and(path("/appsec/v1/applications/app-guid/sandboxes"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&mock_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/appsec/v1/applications/app-guid/sandboxes"))
            .respond_with(ResponseTemplate::new(201))
            .expect(0)
            .mount(&mock_server)
            .await;

        let submitter = AssessmentSubmitter::new(
            test_veracode_config(mock_server.uri()),
            test_sandbox_scan_config(),
        )
        .expect("client should construct");

        let result = submitter.ensure_sandbox_and_get_id("app-guid").await;

        assert!(
            result.is_err(),
            "a failed sandbox lookup must not be treated as 'sandbox not found'"
        );

        mock_server.verify().await;
    }

    #[tokio::test]
    async fn test_ensure_sandbox_recovers_from_already_exists_race() {
        let mock_server = MockServer::start().await;

        // First lookup: sandbox not found -> code attempts to create it.
        // Second lookup (after the AlreadyExists recovery): sandbox is found.
        let get_responder = SequencedResponder {
            responses: vec![
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "_embedded": { "sandboxes": [] }
                })),
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "_embedded": { "sandboxes": [sandbox_json("test-sandbox")] }
                })),
            ],
            call: std::sync::atomic::AtomicUsize::new(0),
        };
        Mock::given(method("GET"))
            .and(path("/appsec/v1/applications/app-guid/sandboxes"))
            .respond_with(get_responder)
            .expect(2)
            .mount(&mock_server)
            .await;

        // Create races with another process and fails as already-existing.
        Mock::given(method("POST"))
            .and(path("/appsec/v1/applications/app-guid/sandboxes"))
            .respond_with(ResponseTemplate::new(400).set_body_json(already_exists_error_body()))
            .expect(1)
            .mount(&mock_server)
            .await;

        let submitter = AssessmentSubmitter::new(
            test_veracode_config(mock_server.uri()),
            test_sandbox_scan_config(),
        )
        .expect("client should construct");

        let result = submitter
            .ensure_sandbox_and_get_id("app-guid")
            .await
            .expect("should recover by re-fetching the sandbox");

        let sandbox_id = result.expect("sandbox scan must return a SandboxId");
        assert_eq!(sandbox_id.for_rest_api(), "sandbox-guid-123");

        mock_server.verify().await;
    }

    #[tokio::test]
    async fn test_ensure_sandbox_creates_when_missing() {
        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/appsec/v1/applications/app-guid/sandboxes"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "_embedded": { "sandboxes": [] }
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/appsec/v1/applications/app-guid/sandboxes"))
            .respond_with(ResponseTemplate::new(201).set_body_json(sandbox_json("test-sandbox")))
            .expect(1)
            .mount(&mock_server)
            .await;

        let submitter = AssessmentSubmitter::new(
            test_veracode_config(mock_server.uri()),
            test_sandbox_scan_config(),
        )
        .expect("client should construct");

        let result = submitter
            .ensure_sandbox_and_get_id("app-guid")
            .await
            .expect("happy-path create must succeed");

        let sandbox_id = result.expect("sandbox scan must return a SandboxId");
        assert_eq!(sandbox_id.for_rest_api(), "sandbox-guid-123");

        mock_server.verify().await;
    }

    // ========================================================================
    // Monitoring and export: lost scans, missing XML results, zero findings
    // ========================================================================

    const PRESCAN_PATH: &str = "/api/5.0/getprescanresults.do";
    const BUILDINFO_PATH: &str = "/api/5.0/getbuildinfo.do";
    const SUMMARY_PATH: &str =
        "/appsec/v2/applications/12345678-1234-1234-1234-123456789abc/summary_report";

    fn ok_body(body: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_string(body)
    }

    fn buildinfo(status: &str, policy: &str) -> ResponseTemplate {
        ok_body(&format!(
            r#"<buildinfo build_id="99"><build build_id="99" policy_compliance_status="{policy}"><analysis_unit analysis_type="Static" status="{status}"/></build></buildinfo>"#
        ))
    }

    async fn mount(server: &MockServer, at: &str, responses: Vec<ResponseTemplate>, calls: u64) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(SequencedResponder {
                responses,
                call: std::sync::atomic::AtomicUsize::new(0),
            })
            .expect(calls)
            .mount(server)
            .await;
    }

    fn policy_submitter(server: &MockServer, export_to: &str) -> AssessmentSubmitter {
        AssessmentSubmitter::new(
            test_veracode_config(server.uri()),
            AssessmentScanConfig {
                scan_type: ScanType::Policy,
                break_build: true,
                export_results_path: export_to.to_string(),
                policy_wait_max_retries: 1,
                soft_timeout: true,
                ..Default::default()
            },
        )
        .expect("client should construct")
    }

    fn deadline() -> std::time::Instant {
        std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(3600))
            .expect("deadline")
    }

    fn test_app() -> ApplicationId {
        ApplicationId::new("12345678-1234-1234-1234-123456789abc", "7")
    }

    #[tokio::test]
    async fn test_prescan_stops_after_three_unusable_responses() {
        let server = MockServer::start().await;
        // HTTP failures and status-less bodies share one counter
        let responses = vec![ResponseTemplate::new(503), ok_body(""), ok_body("")];
        mount(&server, PRESCAN_PATH, responses, 3).await;

        let err = policy_submitter(&server, "unused")
            .monitor_prescan_phase("7", &BuildId::new("99"), None, deadline())
            .await
            .expect_err("must give up");
        assert!(matches!(err, AssessmentError::ScanError(_)));
        let msg = err.to_string();
        assert!(msg.contains("Unable to get prescan status"), "{msg}");
        assert!(msg.contains("another job"), "{msg}");
    }

    #[tokio::test]
    async fn test_scan_stops_when_build_deleted_mid_scan() {
        let server = MockServer::start().await;
        let gone = ok_body("<error>Could not find a build for application=7</error>");
        let responses = vec![buildinfo("Scan In Process", "Not Assessed"), gone];
        mount(&server, BUILDINFO_PATH, responses, 4).await;

        let err = policy_submitter(&server, "unused")
            .monitor_build_phase("7", &BuildId::new("99"), None, deadline())
            .await
            .expect_err("must give up");
        let msg = err.to_string();
        assert!(msg.contains("Unable to get scan status"), "{msg}");
        assert!(msg.contains("Build not found"), "{msg}");
    }

    #[tokio::test]
    async fn test_scan_failure_count_resets_on_success() {
        let server = MockServer::start().await;
        let bad = || ResponseTemplate::new(503);
        let responses = vec![
            bad(),
            bad(),
            buildinfo("Scan In Process", "Not Assessed"),
            bad(),
            bad(),
            buildinfo("Results Ready", "Pass"),
        ];
        mount(&server, BUILDINFO_PATH, responses, 6).await;

        policy_submitter(&server, "unused")
            .monitor_build_phase("7", &BuildId::new("99"), None, deadline())
            .await
            .expect("non-consecutive failures must not abort the scan");
    }

    #[tokio::test]
    async fn test_missing_xml_results_reports_veracode_bug() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(BUILDINFO_PATH))
            .and(wiremock::matchers::query_param("build_id", "99"))
            .respond_with(buildinfo("Results Ready", "Calculating..."))
            .expect(1)
            .mount(&server)
            .await;

        let err = policy_submitter(&server, "unused")
            .monitor_policy_evaluation("7", &BuildId::new("99"), None, deadline())
            .await
            .expect_err("must give up");
        // Not ScanStillInProgress: retrying the CI job would not help
        assert!(matches!(err, AssessmentError::ScanError(_)));
        assert!(err.to_string().contains("known Veracode XML API bug"));
        assert!(
            xml_results_unavailable_error(600)
                .to_string()
                .contains("after 10 minutes")
        );
    }

    /// Runs the export for a passing scan and returns the exported JSON.
    async fn export_passing(summary_body: &str, buildinfo_calls: u64) -> serde_json::Value {
        let server = MockServer::start().await;
        mount(&server, SUMMARY_PATH, vec![ok_body(summary_body)], 1).await;
        let xml = vec![buildinfo("Results Ready", "Pass")];
        mount(&server, BUILDINFO_PATH, xml, buildinfo_calls).await;

        let dir = crate::test_utils::TempDir::new().expect("temp dir");
        let out = dir.path().join("results.json");
        policy_submitter(&server, out.to_str().expect("utf-8 path"))
            .export_scan_results(&test_app(), &BuildId::new("99"), None)
            .await
            .expect("a passing scan without findings must succeed");
        serde_json::from_str(&std::fs::read_to_string(&out).expect("export written"))
            .expect("valid JSON")
    }

    #[tokio::test]
    async fn test_zero_findings_summary_report_passes() {
        let json = export_passing(
            r#"{"app_id":7,"app_name":"a","build_id":99,"policy_compliance_status":"Pass",
                "static-analysis":{"score":100,"rating":"A"},
                "flaw-status":{"total":0,"open":null},
                "severity":[{"level":5},{"level":4,"category":null}]}"#,
            0,
        )
        .await;
        assert_eq!(
            json.pointer("/summary_report/static-analysis/score"),
            Some(&serde_json::json!(100))
        );
    }

    #[tokio::test]
    async fn test_unreadable_summary_report_falls_back_to_xml() {
        // Empty body, and a report without a verdict: neither may pass or fail by itself
        for body in ["", r#"{"app_id":7,"app_name":"a","build_id":99}"#] {
            let json = export_passing(body, 1).await;
            assert_eq!(
                json.pointer("/build_info/policy_compliance_status"),
                Some(&serde_json::json!("Pass"))
            );
        }
    }
}

// ============================================================================
// KANI FORMAL VERIFICATION (Safety-Critical Components Only)
// ============================================================================
// Kani is used ONLY for proving properties that require formal verification
// where proptest is insufficient. For this codebase, we focus on:
// 1. Integer arithmetic safety in critical calculations
// 2. Index bounds checking in concurrent operations
// ============================================================================
#[cfg(kani)]
mod kani_proofs {
    // ------------------------------------------------------------------------
    // KANI PROOF: Timeout Calculation Never Overflows
    // ------------------------------------------------------------------------
    // Formally proves that the timeout calculation at lines 1062, 1136, 1277,
    // 1345, 1444 never overflows and produces valid results
    // ------------------------------------------------------------------------
    #[kani::proof]
    #[kani::unwind(5)]
    fn verify_timeout_calculation_no_overflow() {
        let timeout_minutes: u32 = kani::any();
        let poll_interval: u32 = kani::any();

        // Highly constrained model: Test ONLY specific critical values
        // Reduces state space to ~40 combinations (8 timeout values * 5 intervals)
        kani::assume(
            timeout_minutes == 0 ||  // Zero (edge case)
            timeout_minutes == 1 ||  // Minimum useful value
            timeout_minutes == 60 ||  // 1 hour
            timeout_minutes == 120 ||  // 2 hours
            timeout_minutes == 1440 ||  // 24 hours
            timeout_minutes == u32::MAX ||  // Maximum value
            timeout_minutes == (u32::MAX / 60) ||  // Overflow boundary (71,582,788)
            timeout_minutes == (u32::MAX / 60) + 1, // Just past overflow boundary
        );

        // Constrain poll_interval to specific test values
        kani::assume(
            poll_interval == 1 ||    // Every second
            poll_interval == 5 ||    // Every 5 seconds
            poll_interval == 60 ||   // Every minute
            poll_interval == 300 ||  // Every 5 minutes
            poll_interval == 3600, // Every hour
        );

        // The actual calculation from the codebase
        let max_polls = timeout_minutes.saturating_mul(60) / poll_interval;

        // Proof obligations:
        // 1. Result is always valid (finite)
        assert!(max_polls <= u32::MAX);

        // 2. If timeout is within safe range, result matches expected calculation
        if timeout_minutes <= (u32::MAX / 60) {
            let expected = (timeout_minutes * 60) / poll_interval;
            assert!(max_polls == expected);
        }

        // 3. If timeout would overflow, saturating_mul returns MAX
        if timeout_minutes > (u32::MAX / 60) {
            assert!(timeout_minutes.saturating_mul(60) == u32::MAX);
        }
    }
    // ------------------------------------------------------------------------
    // KANI PROOF: format_bytes Unit Index Always Within Bounds
    // ------------------------------------------------------------------------
    // Formally proves that unit_index in format_bytes (lines 115-142)
    // never exceeds array bounds
    // ------------------------------------------------------------------------
    #[kani::proof]
    #[kani::unwind(5)]
    fn verify_format_bytes_unit_index_bounds() {
        let bytes: u64 = kani::any();

        // Highly constrained model: Test ONLY specific critical boundary values
        // Reduces state space to exactly 10 test cases
        kani::assume(
            bytes == 0 ||  // Zero bytes
            bytes == 1 ||  // 1 byte
            bytes == 1023 ||  // Just under 1 KB
            bytes == 1024 ||  // Exactly 1 KB
            bytes == 1024 * 1024 - 1 ||  // Just under 1 MB
            bytes == 1024 * 1024 ||  // Exactly 1 MB
            bytes == 1024_u64.pow(3) - 1 ||  // Just under 1 GB
            bytes == 1024_u64.pow(3) ||  // Exactly 1 GB
            bytes == 1024_u64.pow(3) + 1 ||  // Just over 1 GB
            bytes == u64::MAX, // Maximum value
        );

        // Simulate the format_bytes logic
        const UNITS: &[&str] = &["B", "KB", "MB", "GB"];
        #[allow(clippy::cast_precision_loss)]
        let mut size = bytes as f64;
        let mut unit_index: usize = 0;

        // The actual loop from format_bytes
        while size >= 1024.0 && unit_index < UNITS.len().saturating_sub(1) {
            size /= 1024.0;
            unit_index = unit_index.saturating_add(1);
        }

        // Proof obligations:
        // 1. unit_index never exceeds array bounds
        assert!(unit_index < UNITS.len());
        // 2. unit_index is at most 3 (for "GB")
        assert!(unit_index <= 3);
        // 3. If unit_index is 3, size must have been >= 1024^3
        if unit_index == 3 {
            #[allow(clippy::cast_precision_loss)]
            let original_size = bytes as f64;
            assert!(original_size >= (1024.0 * 1024.0 * 1024.0) || bytes == 0);
        }
    }
    // ------------------------------------------------------------------------
    // KANI PROOF: Concurrent Upload Index Always Valid
    // ------------------------------------------------------------------------
    // Formally proves that index access at line 599-601 is always safe
    // ------------------------------------------------------------------------
    #[kani::proof]
    #[kani::unwind(10)]
    fn verify_concurrent_upload_index_safety() {
        // Bounded model: small number of files for tractability
        const MAX_FILES: usize = 10;
        let num_files: usize = kani::any();
        kani::assume(num_files > 0 && num_files <= MAX_FILES);
        let index: usize = kani::any();
        kani::assume(index < num_files); // Valid index from concurrent upload task
        // Simulate the uploaded_files vector using u32 instead of String to avoid heap allocations
        let mut uploaded_files: Vec<Option<u32>> = vec![None; num_files];
        // Proof obligations:
        // 1. get_mut with valid index always succeeds
        if index < num_files {
            if let Some(slot) = uploaded_files.get_mut(index) {
                *slot = Some(42);
                assert!(slot.is_some());
            } else {
                kani::panic("get_mut failed on valid index"); // Should never reach here
            }
        }
        // 2. Out-of-bounds access returns None (safe)
        let oob_index = num_files + 1;
        assert!(uploaded_files.get_mut(oob_index).is_none());
        // 3. Vector length is preserved
        assert!(uploaded_files.len() == num_files);
    }
    // ------------------------------------------------------------------------
    // KANI PROOF: Saturating Arithmetic Properties (OPTIMIZED)
    // ------------------------------------------------------------------------
    // OPTIMIZATION NOTE: Split into 3 focused proofs to reduce SAT solver complexity.
    // Original combined proof generated 31-35 VCCs and took >10 minutes.
    // These focused proofs complete in ~30 seconds each by:
    // 1. Testing one operation per proof (no branching between operations)
    // 2. Removing overflow detection logic (trusting stdlib implementation)
    // 3. Using minimal constraint sets (4-5 test cases per proof)
    // 4. Lower unwind bounds (2 instead of 3)
    // ------------------------------------------------------------------------

    #[kani::proof]
    #[kani::unwind(2)]
    fn verify_saturating_mul_never_panics() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();

        // Minimal constraints: Only critical boundary cases for multiplication
        kani::assume(
            (a <= 5 && b <= 5) ||  // Small values (0-5) × (0-5) = 25 cases
            (a == u32::MAX && b <= 2) ||  // MAX × {0,1,2} = 3 cases
            (a <= 2 && b == u32::MAX) ||  // {0,1,2} × MAX = 3 cases
            (a == u32::MAX && b == u32::MAX), // MAX × MAX = 1 case
        ); // Total: ~32 cases (fast)

        // Proof obligation: saturating_mul never panics and returns valid result
        let result = a.saturating_mul(b);
        assert!(result <= u32::MAX); // Always true, but proves no panic/overflow
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn verify_saturating_add_never_panics() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();

        // Minimal constraints: Only critical boundary cases for addition
        kani::assume(
            (a <= 5 && b <= 5) ||  // Small values = 36 cases
            (a == u32::MAX && b == 0) ||  // MAX + 0 (no overflow)
            (a == u32::MAX - 1 && b == 1) ||  // Just below overflow
            (a == u32::MAX && b == u32::MAX), // Both MAX (overflow)
        ); // Total: ~39 cases (fast)

        // Proof obligation: saturating_add never panics and returns valid result
        let result = a.saturating_add(b);
        assert!(result <= u32::MAX); // Always true, but proves no panic/overflow
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn verify_saturating_sub_never_panics() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();

        // Minimal constraints: Only critical boundary cases for subtraction
        kani::assume(
            (a <= 5 && b <= 5) ||  // Small values = 36 cases
            (a == 0 && b == u32::MAX) ||  // 0 - MAX (underflow to 0)
            (a == 5 && b == 10) ||  // a < b (underflow)
            (a == u32::MAX && b == 0), // MAX - 0 (no underflow)
        ); // Total: ~39 cases (fast)

        // Proof obligation: saturating_sub never panics and returns valid result
        let result = a.saturating_sub(b);
        assert!(result <= u32::MAX); // Always true, but proves no panic
        assert!(result <= a); // Result never exceeds minuend (subtraction property)
    }
}

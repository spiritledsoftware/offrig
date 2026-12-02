//! Minimal hand-written `prost` wire definitions pinned to `modal-labs/modal-client`
//! commit `182f99382886f95d688328d0ede45523f13f2efb` (zero `protoc` dependency; `ADR-0018`).
//!
//! Only the ~25 control-plane (`modal.client.ModalClient`) and Task Command Router
//! (`modal.task_command_router.TaskCommandRouter`) RPCs used by `ModalProvider` are
//! modeled here so `crates/offrigd` and `crates/offrig-protocol` stay completely free
//! of gRPC/protobuf crates (`ADR-0001`).

use prost::Message;

// ---------------------------------------------------------------------------
// Enum & protocol constants (`api.proto`, `task_command_router.proto`)
// ---------------------------------------------------------------------------

pub const OBJECT_CREATION_TYPE_UNSPECIFIED: i32 = 0;
pub const OBJECT_CREATION_TYPE_CREATE_IF_MISSING: i32 = 1;

pub const DEPLOYMENT_NAMESPACE_WORKSPACE: i32 = 1;

pub const VOLUME_FS_VERSION_V2: i32 = 2;

pub const GENERIC_STATUS_SUCCESS: i32 = 1;

pub const TASK_EXEC_STDOUT_PIPE: i32 = 1;
pub const TASK_EXEC_STDERR_PIPE: i32 = 1;

pub const TASK_EXEC_FD_STDOUT: i32 = 0;
pub const TASK_EXEC_FD_STDERR: i32 = 1;

pub const SANDBOX_STATE_CREATED: i32 = 1;
pub const SANDBOX_STATE_SCHEDULED: i32 = 2;
pub const SANDBOX_STATE_STARTING: i32 = 3;
pub const SANDBOX_STATE_READY: i32 = 4;
pub const SANDBOX_STATE_TERMINATING: i32 = 5;
pub const SANDBOX_STATE_TERMINATED: i32 = 6;

pub const TERMINATION_REASON_EXITED: i32 = 1;
pub const TERMINATION_REASON_FAILED: i32 = 2;
pub const TERMINATION_REASON_START_FAILED: i32 = 3;
pub const TERMINATION_REASON_USER_TERMINATED: i32 = 4;
pub const TERMINATION_REASON_PREEMPTED: i32 = 5;
pub const TERMINATION_REASON_MEMORY_CONTENTION: i32 = 6;
pub const TERMINATION_REASON_MEMORY_THRASHING: i32 = 7;
pub const TERMINATION_REASON_MEMORY_LIMIT: i32 = 8;
pub const TERMINATION_REASON_TIMEOUT: i32 = 9;
pub const TERMINATION_REASON_IDLE_TIMEOUT: i32 = 10;
pub const TERMINATION_REASON_PLATFORM_ERROR: i32 = 11;
pub const TERMINATION_REASON_SECURITY_POLICY: i32 = 12;
pub const TERMINATION_REASON_SPEND_LIMIT: i32 = 13;
pub const TERMINATION_REASON_APP_STOPPED: i32 = 14;
pub const TERMINATION_REASON_SCHEDULING_TIMEOUT: i32 = 15;

/// Return `true` when `sandbox_id` matches Modal's V1 Sandbox ID format (`sb-` followed by
/// exactly 22 ASCII alphanumeric characters; `modal-client/go/sandbox.go:53-64`).
///
/// All other IDs (including V2 ULID/UUID formats) route to V2 RPCs.
pub fn is_v1_sandbox_id(sandbox_id: &str) -> bool {
    let Some(suffix) = sandbox_id.strip_prefix("sb-") else {
        return false;
    };
    suffix.len() == 22 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
}

// ---------------------------------------------------------------------------
// Control-plane messages (`modal.client`)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct Empty {}

#[derive(Clone, PartialEq, Message)]
pub struct AuthTokenGetRequest {}

#[derive(Clone, PartialEq, Message)]
pub struct AuthTokenGetResponse {
    #[prost(string, tag = "1")]
    pub token: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ClientHelloResponse {
    #[prost(string, tag = "1")]
    pub warning: String,
    #[prost(string, tag = "2")]
    pub image_builder_version: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct EnvironmentGetOrCreateRequest {
    #[prost(string, tag = "1")]
    pub deployment_name: String,
    #[prost(int32, tag = "2")]
    pub object_creation_type: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct EnvironmentSettings {
    #[prost(string, tag = "1")]
    pub image_builder_version: String,
    #[prost(string, tag = "2")]
    pub webhook_suffix: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct EnvironmentMetadata {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(message, optional, tag = "2")]
    pub settings: Option<EnvironmentSettings>,
}

#[derive(Clone, PartialEq, Message)]
pub struct EnvironmentGetOrCreateResponse {
    #[prost(string, tag = "1")]
    pub environment_id: String,
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<EnvironmentMetadata>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AppGetOrCreateRequest {
    #[prost(string, tag = "1")]
    pub app_name: String,
    #[prost(string, tag = "2")]
    pub environment_name: String,
    #[prost(int32, tag = "3")]
    pub object_creation_type: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct AppGetOrCreateResponse {
    #[prost(string, tag = "1")]
    pub app_id: String,
}

// --- Retry / status details (`api.proto:4270-4283`) ---

#[derive(Clone, PartialEq, Message)]
pub struct ProtoAny {
    #[prost(string, tag = "1")]
    pub type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RpcStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
    #[prost(message, repeated, tag = "3")]
    pub details: Vec<ProtoAny>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RpcRetryPolicy {
    #[prost(float, tag = "1")]
    pub retry_after_secs: f32,
}

// --- Images & Named Images (`api.proto:3325-3559`) ---

#[derive(Clone, PartialEq, Message)]
pub struct BaseImage {
    #[prost(string, tag = "1")]
    pub image_id: String,
    #[prost(string, tag = "2")]
    pub docker_tag: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Image {
    #[prost(message, repeated, tag = "5")]
    pub base_images: Vec<BaseImage>,
    #[prost(string, repeated, tag = "6")]
    pub dockerfile_commands: Vec<String>,
    #[prost(string, tag = "26")]
    pub platform: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct GenericResult {
    #[prost(int32, tag = "1")]
    pub status: i32,
    #[prost(string, tag = "2")]
    pub exception: String,
    #[prost(int32, tag = "3")]
    pub exitcode: i32,
    #[prost(string, tag = "4")]
    pub traceback: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageGetOrCreateRequest {
    #[prost(message, optional, tag = "2")]
    pub image: Option<Image>,
    #[prost(string, tag = "4")]
    pub app_id: String,
    #[prost(bool, tag = "7")]
    pub force_build: bool,
    #[prost(int32, tag = "8")]
    pub namespace: i32,
    #[prost(string, tag = "9")]
    pub builder_version: String,
    #[prost(bool, tag = "11")]
    pub ignore_cache: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageGetOrCreateResponse {
    #[prost(string, tag = "1")]
    pub image_id: String,
    #[prost(message, optional, tag = "2")]
    pub result: Option<GenericResult>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageJoinStreamingRequest {
    #[prost(string, tag = "1")]
    pub image_id: String,
    #[prost(float, tag = "2")]
    pub timeout: f32,
    #[prost(string, tag = "3")]
    pub last_entry_id: String,
    #[prost(bool, tag = "4")]
    pub include_logs_for_finished: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskLogs {
    #[prost(string, tag = "1")]
    pub data: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageJoinStreamingResponse {
    #[prost(message, optional, tag = "1")]
    pub result: Option<GenericResult>,
    #[prost(message, repeated, tag = "2")]
    pub task_logs: Vec<TaskLogs>,
    #[prost(string, tag = "3")]
    pub entry_id: String,
    #[prost(bool, tag = "4")]
    pub eof: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImagePublishRequest {
    #[prost(string, tag = "1")]
    pub image_id: String,
    #[prost(string, tag = "2")]
    pub tag: String,
    #[prost(string, tag = "3")]
    pub environment_name: String,
    #[prost(bool, tag = "4")]
    pub allow_public: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImagePublishResponse {
    #[prost(string, tag = "1")]
    pub image_id: String,
    #[prost(string, tag = "2")]
    pub revision_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageGetByTagRequest {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(string, tag = "2")]
    pub environment_name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageGetByTagResponse {
    #[prost(string, tag = "1")]
    pub image_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageListTagsRequest {
    #[prost(string, tag = "1")]
    pub environment_name: String,
    #[prost(string, tag = "2")]
    pub tag_prefix: String,
    #[prost(uint32, tag = "3")]
    pub max_objects: u32,
    #[prost(string, tag = "4")]
    pub page_token: String,
    #[prost(string, tag = "5")]
    pub image_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageListTagsItem {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(string, tag = "2")]
    pub image_id: String,
    #[prost(string, tag = "3")]
    pub revision_id: String,
    #[prost(double, tag = "4")]
    pub created_at: f64,
    #[prost(double, tag = "5")]
    pub updated_at: f64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageListTagsResponse {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<ImageListTagsItem>,
    #[prost(string, tag = "2")]
    pub next_page_token: String,
    #[prost(string, tag = "3")]
    pub environment_name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageNameDeleteRequest {
    #[prost(string, tag = "1")]
    pub tag: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ImageDeleteRequest {
    #[prost(string, tag = "1")]
    pub image_id: String,
}

// --- Sandboxes (V1 + V2, `api.proto:3259-5003`) ---

#[derive(Clone, PartialEq, Message)]
pub struct GpuConfig {
    #[prost(int32, tag = "1")]
    pub r#type: i32,
    #[prost(uint32, tag = "2")]
    pub count: u32,
    #[prost(string, tag = "4")]
    pub gpu_type: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Resources {
    #[prost(uint32, tag = "2")]
    pub memory_mb: u32,
    #[prost(uint32, tag = "3")]
    pub milli_cpu: u32,
    #[prost(message, optional, tag = "4")]
    pub gpu_config: Option<GpuConfig>,
    #[prost(uint32, tag = "5")]
    pub memory_mb_max: u32,
    #[prost(uint32, tag = "7")]
    pub milli_cpu_max: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct SchedulerPlacement {
    #[prost(string, repeated, tag = "4")]
    pub regions: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Sandbox {
    #[prost(string, repeated, tag = "1")]
    pub entrypoint_args: Vec<String>,
    #[prost(string, tag = "3")]
    pub image_id: String,
    #[prost(message, optional, tag = "5")]
    pub resources: Option<Resources>,
    #[prost(uint32, tag = "7")]
    pub timeout_secs: u32,
    #[prost(string, optional, tag = "8")]
    pub workdir: Option<String>,
    #[prost(message, optional, tag = "17")]
    pub scheduler_placement: Option<SchedulerPlacement>,
    #[prost(string, optional, tag = "28")]
    pub runtime: Option<String>,
    #[prost(string, optional, tag = "30")]
    pub name: Option<String>,
    #[prost(uint32, optional, tag = "33")]
    pub idle_timeout_secs: Option<u32>,
    #[prost(message, repeated, tag = "47")]
    pub ranked_gpus: Vec<GpuConfig>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxTag {
    #[prost(string, tag = "1")]
    pub tag_name: String,
    #[prost(string, tag = "2")]
    pub tag_value: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxCreateRequest {
    #[prost(string, tag = "1")]
    pub app_id: String,
    #[prost(message, optional, tag = "2")]
    pub definition: Option<Sandbox>,
    #[prost(string, tag = "3")]
    pub environment_name: String,
    #[prost(message, repeated, tag = "4")]
    pub tags: Vec<SandboxTag>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxCreateResponse {
    #[prost(string, tag = "1")]
    pub sandbox_id: String,
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<SandboxHandleMetadata>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxCreateV2Request {
    #[prost(string, tag = "1")]
    pub app_id: String,
    #[prost(message, optional, tag = "2")]
    pub definition: Option<Sandbox>,
    #[prost(message, repeated, tag = "4")]
    pub tags: Vec<SandboxTag>,
}

#[derive(Clone, PartialEq, Message)]
pub struct CommandRouterAccess {
    #[prost(string, tag = "1")]
    pub jwt: String,
    #[prost(string, tag = "2")]
    pub url: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxCreateV2Response {
    #[prost(string, tag = "1")]
    pub sandbox_id: String,
    #[prost(string, tag = "3")]
    pub task_id: String,
    #[prost(message, optional, tag = "5")]
    pub command_router_access: Option<CommandRouterAccess>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxGetCommandRouterAccessRequest {
    #[prost(string, tag = "1")]
    pub sandbox_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxGetCommandRouterAccessResponse {
    #[prost(string, tag = "1")]
    pub jwt: String,
    #[prost(string, tag = "2")]
    pub url: String,
    #[prost(string, tag = "3")]
    pub worker_ipv4_address: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxGetTaskIdRequest {
    #[prost(string, tag = "1")]
    pub sandbox_id: String,
    #[prost(float, optional, tag = "2")]
    pub timeout: Option<f32>,
    #[prost(bool, tag = "3")]
    pub wait_until_ready: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxGetTaskIdResponse {
    #[prost(string, optional, tag = "1")]
    pub task_id: Option<String>,
    #[prost(message, optional, tag = "2")]
    pub task_result: Option<GenericResult>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskGetCommandRouterAccessRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskGetCommandRouterAccessResponse {
    #[prost(string, tag = "1")]
    pub jwt: String,
    #[prost(string, tag = "2")]
    pub url: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxTerminateRequest {
    #[prost(string, tag = "1")]
    pub sandbox_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxTerminateResponse {
    #[prost(message, optional, tag = "1")]
    pub existing_result: Option<GenericResult>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxListRequest {
    #[prost(string, tag = "1")]
    pub app_id: String,
    #[prost(double, tag = "2")]
    pub before_timestamp: f64,
    #[prost(string, tag = "3")]
    pub environment_name: String,
    #[prost(bool, tag = "4")]
    pub include_finished: bool,
    #[prost(message, repeated, tag = "5")]
    pub tags: Vec<SandboxTag>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResourceValue {
    #[prost(uint32, tag = "1")]
    pub value: u32,
    #[prost(bool, tag = "2")]
    pub is_default: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResourceInfo {
    #[prost(message, optional, tag = "1")]
    pub memory_mb: Option<ResourceValue>,
    #[prost(message, optional, tag = "2")]
    pub milli_cpu: Option<ResourceValue>,
    #[prost(string, tag = "3")]
    pub gpu_type: String,
    #[prost(uint32, tag = "4")]
    pub memory_mb_max: u32,
    #[prost(uint32, tag = "6")]
    pub milli_cpu_max: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxStatus {
    #[prost(int32, tag = "1")]
    pub state: i32,
    #[prost(string, tag = "2")]
    pub state_str: String,
    #[prost(int32, tag = "4")]
    pub termination_reason: i32,
    #[prost(string, tag = "5")]
    pub termination_reason_str: String,
    #[prost(int32, optional, tag = "7")]
    pub exit_code: Option<i32>,
    #[prost(string, optional, tag = "8")]
    pub message: Option<String>,
    #[prost(bool, tag = "11")]
    pub is_terminal: bool,
    #[prost(bool, tag = "12")]
    pub is_running: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct ModalSandboxInfo {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(double, tag = "3")]
    pub created_at: f64,
    #[prost(string, tag = "5")]
    pub app_id: String,
    #[prost(message, repeated, tag = "6")]
    pub tags: Vec<SandboxTag>,
    #[prost(string, tag = "7")]
    pub name: String,
    #[prost(string, tag = "8")]
    pub image_id: String,
    #[prost(message, optional, tag = "9")]
    pub resource_info: Option<ResourceInfo>,
    #[prost(string, repeated, tag = "10")]
    pub regions: Vec<String>,
    #[prost(uint32, tag = "11")]
    pub timeout_secs: u32,
    #[prost(uint32, optional, tag = "12")]
    pub idle_timeout_secs: Option<u32>,
    #[prost(message, optional, tag = "17")]
    pub status: Option<SandboxStatus>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxListResponse {
    #[prost(message, repeated, tag = "1")]
    pub sandboxes: Vec<ModalSandboxInfo>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxGetFromNameRequest {
    #[prost(string, tag = "1")]
    pub sandbox_name: String,
    #[prost(string, tag = "2")]
    pub environment_name: String,
    #[prost(string, tag = "3")]
    pub app_name: String,
    #[prost(bool, tag = "4")]
    pub include_terminated: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxHandleMetadata {
    #[prost(message, optional, tag = "1")]
    pub result: Option<GenericResult>,
    #[prost(string, tag = "2")]
    pub app_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxGetFromNameResponse {
    #[prost(string, tag = "1")]
    pub sandbox_id: String,
    #[prost(message, optional, tag = "2")]
    pub metadata: Option<SandboxHandleMetadata>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxTagsGetRequest {
    #[prost(string, tag = "1")]
    pub sandbox_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxTagsGetResponse {
    #[prost(message, repeated, tag = "1")]
    pub tags: Vec<SandboxTag>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxGetStatusRequest {
    #[prost(string, tag = "1")]
    pub sandbox_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxGetStatusResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<SandboxStatus>,
}

// --- Unmounted Volumes v2 (`api.proto:5844-6015`) ---

#[derive(Clone, PartialEq, Message)]
pub struct VolumeGetOrCreateRequest {
    #[prost(string, tag = "1")]
    pub deployment_name: String,
    #[prost(string, tag = "3")]
    pub environment_name: String,
    #[prost(int32, tag = "4")]
    pub object_creation_type: i32,
    #[prost(int32, tag = "6")]
    pub version: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumeGetOrCreateResponse {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(int32, tag = "2")]
    pub version: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumeListFiles2Request {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(uint32, optional, tag = "3")]
    pub max_entries: Option<u32>,
    #[prost(bool, tag = "4")]
    pub recursive: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct FileEntry {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(int32, tag = "2")]
    pub file_type: i32,
    #[prost(uint64, tag = "3")]
    pub mtime: u64,
    #[prost(uint64, tag = "4")]
    pub size: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumeListFiles2Response {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<FileEntry>,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumeGetFile2Request {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(uint64, tag = "3")]
    pub start: u64,
    #[prost(uint64, tag = "4")]
    pub len: u64,
    #[prost(bool, tag = "5")]
    pub client_pads_blocks: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumeGetFile2Response {
    #[prost(string, repeated, tag = "1")]
    pub get_urls: Vec<String>,
    #[prost(uint64, tag = "2")]
    pub size: u64,
    #[prost(uint64, tag = "3")]
    pub start: u64,
    #[prost(uint64, tag = "4")]
    pub len: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumePutBlock {
    #[prost(bytes = "vec", tag = "1")]
    pub contents_sha256: Vec<u8>,
    #[prost(bytes = "vec", optional, tag = "2")]
    pub put_response: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumePutFile {
    #[prost(string, tag = "1")]
    pub path: String,
    #[prost(uint64, tag = "2")]
    pub size: u64,
    #[prost(message, repeated, tag = "3")]
    pub blocks: Vec<VolumePutBlock>,
    #[prost(uint32, optional, tag = "4")]
    pub mode: Option<u32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumePutFiles2Request {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(message, repeated, tag = "2")]
    pub files: Vec<VolumePutFile>,
    #[prost(bool, tag = "3")]
    pub disallow_overwrite_existing_files: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumeMissingBlock {
    #[prost(uint64, tag = "1")]
    pub file_index: u64,
    #[prost(uint64, tag = "2")]
    pub block_index: u64,
    #[prost(string, tag = "3")]
    pub put_url: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumePutFiles2Response {
    #[prost(message, repeated, tag = "1")]
    pub missing_blocks: Vec<VolumeMissingBlock>,
}

#[derive(Clone, PartialEq, Message)]
pub struct VolumeRemoveFile2Request {
    #[prost(string, tag = "1")]
    pub volume_id: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(bool, tag = "3")]
    pub recursive: bool,
}

// ---------------------------------------------------------------------------
// Task Command Router (`modal.task_command_router`)
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Message)]
pub struct SandboxWaitUntilReadyTcrRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(float, tag = "2")]
    pub timeout: f32,
}

#[derive(Clone, PartialEq, Message)]
pub struct SandboxWaitUntilReadyTcrResponse {
    #[prost(double, tag = "1")]
    pub ready_at: f64,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStartRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(string, tag = "2")]
    pub exec_id: String,
    #[prost(string, repeated, tag = "3")]
    pub command_args: Vec<String>,
    #[prost(int32, tag = "4")]
    pub stdout_config: i32,
    #[prost(int32, tag = "5")]
    pub stderr_config: i32,
    #[prost(uint32, optional, tag = "6")]
    pub timeout_secs: Option<u32>,
    #[prost(string, optional, tag = "7")]
    pub workdir: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStartResponse {}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdinStatusRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(string, tag = "2")]
    pub exec_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdinStatusResponse {
    #[prost(uint64, tag = "1")]
    pub num_bytes_written: u64,
    #[prost(bool, tag = "2")]
    pub closed: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdinWriteRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(string, tag = "2")]
    pub exec_id: String,
    #[prost(uint64, tag = "3")]
    pub offset: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub data: Vec<u8>,
    #[prost(bool, tag = "5")]
    pub eof: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdinWriteResponse {}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdinWriteStreamStart {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(string, tag = "2")]
    pub exec_id: String,
    #[prost(uint64, tag = "3")]
    pub offset: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdinWriteStreamEnd {}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum StdinStreamPayload {
    #[prost(message, tag = "1")]
    Start(TaskExecStdinWriteStreamStart),
    #[prost(bytes, tag = "2")]
    Data(Vec<u8>),
    #[prost(message, tag = "3")]
    End(TaskExecStdinWriteStreamEnd),
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdinWriteStreamRequest {
    #[prost(oneof = "StdinStreamPayload", tags = "1, 2, 3")]
    pub payload: Option<StdinStreamPayload>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdinWriteStreamResponse {}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdioReadRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(string, tag = "2")]
    pub exec_id: String,
    #[prost(uint64, tag = "3")]
    pub offset: u64,
    #[prost(int32, tag = "4")]
    pub file_descriptor: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecStdioReadResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecWaitRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(string, tag = "2")]
    pub exec_id: String,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ExecExitStatus {
    #[prost(int32, tag = "1")]
    Code(i32),
    #[prost(int32, tag = "2")]
    Signal(i32),
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskExecWaitResponse {
    #[prost(oneof = "ExecExitStatus", tags = "1, 2")]
    pub exit_status: Option<ExecExitStatus>,
    #[prost(int32, tag = "3")]
    pub stop_reason: i32,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskSnapshotFilesystemRequest {
    #[prost(string, tag = "1")]
    pub task_id: String,
    #[prost(string, tag = "2")]
    pub snapshot_id: String,
    #[prost(int64, optional, tag = "3")]
    pub ttl_seconds: Option<i64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TaskSnapshotFilesystemResponse {
    #[prost(string, tag = "1")]
    pub image_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_sandbox_id_classification_matches_modal_go() {
        assert!(is_v1_sandbox_id("sb-AbCdEf0123456789abcdef"));
        assert!(!is_v1_sandbox_id("sb-019a1234567890abcdef123456")); // 26 chars (V2 ULID)
        assert!(!is_v1_sandbox_id("sb-short"));
        assert!(!is_v1_sandbox_id("sb-AbCdEf0123456789abcde_")); // underscore not alphanumeric
        assert!(!is_v1_sandbox_id("im-AbCdEf0123456789abcdef"));
    }

    #[test]
    fn gpu_and_v1_create_roundtrip_wire_encoding() {
        let req = SandboxCreateRequest {
            app_id: "ap-123".to_string(),
            definition: Some(Sandbox {
                entrypoint_args: vec!["/bin/sh".into()],
                image_id: "im-abc".to_string(),
                resources: Some(Resources {
                    memory_mb: 2048,
                    milli_cpu: 2000,
                    gpu_config: Some(GpuConfig {
                        r#type: 0,
                        count: 2,
                        gpu_type: "A100-80GB".to_string(),
                    }),
                    memory_mb_max: 2048,
                    milli_cpu_max: 2000,
                }),
                timeout_secs: 86400,
                workdir: Some("/workspace".to_string()),
                scheduler_placement: Some(SchedulerPlacement {
                    regions: vec!["us-east".to_string()],
                }),
                runtime: Some("gvisor".to_string()),
                name: Some("offrig-sb-0123456789ab".to_string()),
                idle_timeout_secs: Some(420),
                ranked_gpus: vec![
                    GpuConfig {
                        r#type: 0,
                        count: 2,
                        gpu_type: "A100-80GB".to_string(),
                    },
                    GpuConfig {
                        r#type: 0,
                        count: 1,
                        gpu_type: "H100".to_string(),
                    },
                ],
            }),
            environment_name: String::new(),
            tags: vec![SandboxTag {
                tag_name: "offrig.managed".into(),
                tag_value: "1".into(),
            }],
        };
        let encoded = req.encode_to_vec();
        let decoded = SandboxCreateRequest::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, req);
    }
}

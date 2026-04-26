pub mod archive;
pub mod job;
pub mod overlay;
pub mod supervisor;

pub use archive::{archive_incident, list_incidents, replay_incident, IncidentRecord, ReplayReceipt};
pub use overlay::{
    capture_merged_workspace_snapshot, capture_workspace_snapshot, commit_overlay_to_workspace,
    compute_workspace_base_digest, restore_workspace_generation, restore_workspace_snapshot,
};
pub use supervisor::{
    run_from_existing_checkpoint, run_guarded_branch_matrix, run_guarded_session, BranchWorldSpec,
    CheckpointGenRecord, GuardBranchMatrixReceipt, GuardLifecycleOutcome, GuardResumeConfig,
    GuardRunConfig, GuardSessionReceipt,
};

//! Native UEP Providers (Phase 1 simulation + Phase 4D real-world connectors).

pub mod dataset;
pub mod fs;
pub mod google_drive;
pub mod http_wire;
pub mod math;
pub mod memdb;
pub mod object_store;
pub mod postgres;
pub mod supabase;

pub use dataset::DatasetProvider;
pub use fs::SandboxedFsProvider;
pub use google_drive::{GoogleDriveOAuthConfig, GoogleDriveProvider};
pub use math::MathProvider;
pub use memdb::MemDbProvider;
pub use object_store::{ObjectStorageProvider, ObjectStoreConfig};
pub use postgres::{PostgresProvider, PostgresProviderConfig};
pub use supabase::{SupabaseProvider, SupabaseProviderConfig, SupabaseUserContext};

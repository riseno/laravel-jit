use laravel::db::Transaction;

/// The locks under which one server at a time changes a subject's access, as laravel-rust's
/// `database` cache store keeps them.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("jit_locks", |table| {
            table.string("key").primary();
            table.string("owner");
            table.timestamp("expiration").index();
        })
        .await
}

use laravel::db::Transaction;

/// Append-only: the crate inserts rows and never changes or deletes them.
pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("jit_audit", |table| {
            table.id();
            table.big_integer("grant_id").nullable().index();
            table.string("action").length(16);
            table.string("actor");
            table.string("provider").length(64);
            table.string("connection").nullable();
            table.string("org");
            table.string("target").nullable();
            table.string("subject").nullable();
            table.text("before").nullable();
            table.text("after").nullable();
            table.string("response_id").nullable();
            table.boolean("dry_run").default(false);
            table.timestamp("created_at");
        })
        .await
}

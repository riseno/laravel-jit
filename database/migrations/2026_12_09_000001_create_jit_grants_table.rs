use laravel::db::Transaction;

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("jit_grants", |table| {
            table.id();
            table.string("provider").length(64);
            table.string("connection").nullable();
            table.string("host");
            table.string("org");
            table.string("target_type").length(16);
            table.string("target");
            table.string("target_id").nullable();
            table.string("subject_type").length(16);
            table.string("subject");
            table.string("subject_id").nullable();
            table.string("permission").length(64);
            table.string("status").length(16);
            table.text("reason");
            table.string("requester");
            table.string("approver").nullable();
            table.string("prior").length(64).nullable();
            table.boolean("preexisting").default(false);
            table.boolean("dry_run").default(false);
            table.boolean("remove_prior").default(false);
            table.timestamp("expires_at").nullable();
            table.timestamp("applied_at").nullable();
            table.timestamp("ended_at").nullable();
            table.integer("attempts").default(0);
            table.text("last_error").nullable();
            table.timestamp("created_at");
            table.timestamp("updated_at");

            table.index(["status", "expires_at"]);
        })
        .await
}

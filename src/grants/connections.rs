//! Grants through credentials the application holds: a grant names a connection, and the
//! application's resolver gives its credentials each time the provider is needed.

use std::sync::Arc;

use crate::{Error, Jit, Provider};

#[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
pub(crate) type Resolver = Arc<
    dyn Fn(
            String,
        )
            -> std::pin::Pin<Box<dyn Future<Output = laravel::Result<crate::Credentials>> + Send>>
        + Send
        + Sync,
>;

impl Jit {
    /// The provider a grant goes through: the one registered as `name`, or with a connection,
    /// the one [`build`](Self::build) makes from the connection's credentials. A connection never
    /// falls back to the registered provider and its credentials.
    pub(crate) async fn provider_for(
        &self,
        name: &str,
        connection: Option<&str>,
    ) -> crate::Result<Arc<dyn Provider>> {
        let Some(connection) = connection else {
            return self.provider(name);
        };
        let failed = |message: String| Error::Connection {
            connection: connection.to_owned(),
            message,
        };
        #[cfg(any(feature = "github", feature = "gitlab", feature = "bitbucket"))]
        {
            let resolver = self.connections.as_ref().ok_or_else(|| {
                failed("register `JitServiceProvider::connections_using`".to_owned())
            })?;
            let credentials = resolver(connection.to_owned())
                .await
                .map_err(|error| failed(error.to_string()))?;
            if credentials.name() != name {
                return Err(failed(format!(
                    "its credentials are for {}, and the grant is for {name}",
                    credentials.name()
                )));
            }
            self.build(credentials)
                .map_err(|error| failed(error.to_string()))
        }
        #[cfg(not(any(feature = "github", feature = "gitlab", feature = "bitbucket")))]
        Err(failed(format!(
            "enable the `github`, `gitlab` or `bitbucket` feature for {name}"
        )))
    }
}

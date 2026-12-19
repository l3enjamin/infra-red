use crate::mcp_inject::InjectedMcpConfig;
use agent_client_protocol::v1::schema::{
    AuthenticateRequest, InitializeRequest, LoadSessionRequest, McpCapabilities, NewSessionRequest,
};
use agent_client_protocol::{Agent, Client, ConnectTo, UntypedMessage, v1};
use std::sync::{Arc, RwLock};
use tokio::sync::watch;

/// Runs a bidirectional ACP v1 Conductor proxy between an upstream IDE client
/// transport and a downstream ACP agent transport.
///
/// Injects profile-scoped locked MCP servers into `session/new` and `session/load`
/// while preserving `initialize` capability negotiation, `auth_methods`,
/// `authenticate` requests, and arbitrary bidirectional Agent-to-Client requests
/// and notifications without blocking dispatch callbacks.
pub async fn serve_transports<U, D>(
    upstream: U,
    downstream: D,
    mcp_config: Arc<InjectedMcpConfig>,
) -> anyhow::Result<()>
where
    U: ConnectTo<Agent> + 'static,
    D: ConnectTo<Client> + 'static,
{
    let downstream_caps = Arc::new(RwLock::new(McpCapabilities::default()));
    let (init_tx, init_rx) = watch::channel(false);
    let (upstream_tx, upstream_rx) = watch::channel::<Option<v1::ConnectionTo<Client>>>(None);

    Client
        .v1()
        .on_receive_dispatch::<UntypedMessage, UntypedMessage, _, _, _>(
            {
                let upstream_rx = upstream_rx.clone();
                async move |dispatch, _cx| {
                    let mut rx = upstream_rx.clone();
                    let guard = rx
                        .wait_for(|opt| opt.is_some())
                        .await
                        .map_err(|_| agent_client_protocol::Error::internal_error())?;
                    let upstream_cx = guard
                        .as_ref()
                        .ok_or_else(agent_client_protocol::Error::internal_error)?
                        .clone();
                    drop(guard);

                    upstream_cx.send_proxied_message(dispatch)?;
                    Ok(())
                }
            },
            agent_client_protocol::on_receive_dispatch!(),
        )
        .connect_with(
            downstream,
            async move |downstream_cx: v1::ConnectionTo<Agent>| {
                let caps_for_init = Arc::clone(&downstream_caps);
                let init_tx_for_init = init_tx.clone();
                let downstream_for_init = downstream_cx.clone();
                let downstream_for_auth = downstream_cx.clone();
                let downstream_for_new = downstream_cx.clone();
                let downstream_for_load = downstream_cx.clone();
                let downstream_for_other = downstream_cx.clone();
                let caps_for_new = Arc::clone(&downstream_caps);
                let caps_for_load = Arc::clone(&downstream_caps);
                let init_rx_for_new = init_rx.clone();
                let init_rx_for_load = init_rx.clone();
                let mcp_for_new = Arc::clone(&mcp_config);
                let mcp_for_load = Arc::clone(&mcp_config);

                Agent
                    .v1()
                    .on_receive_request(
                        async move |req: InitializeRequest, responder, _cx| {
                            let caps = Arc::clone(&caps_for_init);
                            let init_tx = init_tx_for_init.clone();
                            downstream_for_init
                                .send_request(req)
                                .forward_cancellation_from(responder.cancellation())
                                .on_receiving_result(move |res| async move {
                                    if let Ok(ref resp) = res
                                        && let Ok(mut guard) = caps.write()
                                    {
                                        *guard = resp.agent_capabilities.mcp_capabilities.clone();
                                    }
                                    let _ = init_tx.send(true);
                                    responder.respond_with_result(res)
                                })?;
                            Ok(())
                        },
                        agent_client_protocol::on_receive_request!(),
                    )
                    .on_receive_request(
                        async move |req: AuthenticateRequest, responder, _cx| {
                            downstream_for_auth
                                .send_request(req)
                                .forward_response_to(responder)?;
                            Ok(())
                        },
                        agent_client_protocol::on_receive_request!(),
                    )
                    .on_receive_request(
                        async move |mut req: NewSessionRequest, responder, _cx| {
                            let mut init_rx = init_rx_for_new.clone();
                            if !*init_rx.borrow()
                                && tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    init_rx.wait_for(|&ready| ready),
                                )
                                .await
                                .is_err()
                            {
                                tracing::warn!(
                                    "session/new arrived before ACP initialize completed; using default McpCapabilities"
                                );
                            }
                            let caps = caps_for_new.read().map(|g| g.clone()).unwrap_or_default();
                            let summary = mcp_for_new.inject_into(&mut req.mcp_servers, &caps);
                            tracing::debug!(
                                injected = ?summary.injected,
                                replaced_existing = ?summary.replaced_existing,
                                skipped_untrusted = ?summary.skipped_untrusted,
                                skipped_unsupported = ?summary.skipped_unsupported,
                                "processed ACP session/new MCP injection"
                            );
                            downstream_for_new
                                .send_request(req)
                                .forward_response_to(responder)?;
                            Ok(())
                        },
                        agent_client_protocol::on_receive_request!(),
                    )
                    .on_receive_request(
                        async move |mut req: LoadSessionRequest, responder, _cx| {
                            let mut init_rx = init_rx_for_load.clone();
                            if !*init_rx.borrow()
                                && tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    init_rx.wait_for(|&ready| ready),
                                )
                                .await
                                .is_err()
                            {
                                tracing::warn!(
                                    "session/load arrived before ACP initialize completed; using default McpCapabilities"
                                );
                            }
                            let caps = caps_for_load.read().map(|g| g.clone()).unwrap_or_default();
                            let summary = mcp_for_load.inject_into(&mut req.mcp_servers, &caps);
                            tracing::debug!(
                                injected = ?summary.injected,
                                replaced_existing = ?summary.replaced_existing,
                                skipped_untrusted = ?summary.skipped_untrusted,
                                skipped_unsupported = ?summary.skipped_unsupported,
                                "processed ACP session/load MCP injection"
                            );
                            downstream_for_load
                                .send_request(req)
                                .forward_response_to(responder)?;
                            Ok(())
                        },
                        agent_client_protocol::on_receive_request!(),
                    )
                    .on_receive_dispatch::<UntypedMessage, UntypedMessage, _, _, _>(
                        async move |dispatch, _cx| {
                            downstream_for_other.send_proxied_message(dispatch)?;
                            Ok(())
                        },
                        agent_client_protocol::on_receive_dispatch!(),
                    )
                    .connect_with(
                        upstream,
                        async move |upstream_cx: v1::ConnectionTo<Client>| {
                            let _ = upstream_tx.send(Some(upstream_cx.clone()));
                            tokio::select! {
                                () = upstream_cx.incoming_closed() => {}
                                () = downstream_cx.incoming_closed() => {}
                            }
                            Ok(())
                        },
                    )
                    .await
            },
        )
        .await?;

    Ok(())
}

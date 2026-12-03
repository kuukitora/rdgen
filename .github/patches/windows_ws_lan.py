"""Enable BetterDesk's WebSocket rendezvous with native LAN TCP on RustDesk 1.5.3."""

import argparse
from pathlib import Path


def replace_once(source, old, new, description):
    if source.count(old) != 1:
        raise ValueError(f"RustDesk's {description} has changed.")
    return source.replace(old, new, 1)


def patch_websocket(source):
    return replace_once(
        source,
        """        let request = url
            .into_client_request()
            .map_err(|e| Error::new(ErrorKind::Other, e))?;
        let connector =""",
        """        let mut request = url
            .into_client_request()
            .map_err(|e| Error::new(ErrorKind::Other, e))?;
        if use_ws() && request.uri().path() == "/ws/id" {
            request.headers_mut().insert(
                "x-bd-ws-lan",
                tungstenite::http::HeaderValue::from_static("1"),
            );
        }
        let connector =""",
        "WebSocket upgrade request",
    )


def patch_host(source):
    anchor = """            Some(rendezvous_message::Union::FetchLocalAddr(fla)) => {
                let rz = self.clone();"""
    source = replace_once(
        source, anchor, """            Some(rendezvous_message::Union::FetchLocalAddr(fla)) => {
                if use_ws() {
                    if let Sink::Stream(stream) = sink {
                        if matches!(&*stream, Stream::WebSocket(_)) {
                            allow_err!(Self::offer_ws_lan(fla, stream, server.clone()).await);
                        }
                    }
                    // BetterDesk owns the timed fallback and the relay UUID.
                    return Ok(());
                }
                let rz = self.clone();""",
        "FetchLocalAddr dispatch",
    )
    anchor = "    async fn handle_intranet(&self, fla: FetchLocalAddr, server: ServerPtr) -> ResultType<()> {"
    source = replace_once(
        source, anchor, """    async fn offer_ws_lan(
        fla: FetchLocalAddr,
        rendezvous: &mut Stream,
        server: ServerPtr,
    ) -> ResultType<()> {
        if Config::is_proxy() || config::is_disable_tcp_listen() {
            bail!("WS LAN TCP listening is disabled by local policy");
        }
        let bound = hbb_common::try_into_v4(rendezvous.local_addr());
        let private_ip = match bound.ip() {
            std::net::IpAddr::V4(ip) => ip.is_private(),
            std::net::IpAddr::V6(ip) => (ip.segments()[0] & 0xfe00) == 0xfc00,
        };
        if !private_ip {
            bail!("WS rendezvous did not use a private LAN interface");
        }
        let Some(slot) = TCP_PUNCHES.take() else {
            bail!("no place among the punches in flight");
        };
        let listener = tokio::net::TcpListener::bind(SocketAddr::new(bound.ip(), 0)).await?;
        let local_addr = listener.local_addr()?;
        let meta = connection_meta(
            fla.control_permissions.into_option(),
            fla.controlled_context.into_option(),
        );
        let mut msg = Message::new();
        msg.set_local_addr(LocalAddr {
            id: Config::get_id(),
            socket_addr: fla.socket_addr,
            local_addr: AddrMangle::encode(local_addr).into(),
            relay_server: fla.relay_server,
            version: crate::VERSION.to_owned(),
            ..Default::default()
        });
        hbb_common::timeout(500, rendezvous.send(&msg)).await??;

        tokio::spawn(async move {
            let accepted = hbb_common::timeout(1_500, listener.accept()).await;
            drop(listener);
            drop(slot);
            if let Ok(Ok((stream, peer_addr))) = accepted {
                stream.set_nodelay(true).ok();
                let stream = Stream::from(stream, local_addr);
                allow_err!(crate::server::create_tcp_connection(
                    server, stream, peer_addr, true, meta,
                ).await);
            }
        });
        Ok(())
    }

""" + anchor, "native LAN rendezvous handler",
    )
    return replace_once(
        source,
        """        if !is_reported_relay(&rr.relay_server, now)
            && check_port(&rr.relay_server, config::RELAY_PORT)
                != check_port(self.get_relay_server(String::new()), config::RELAY_PORT)
        {""",
        """        let relay = check_port(&rr.relay_server, config::RELAY_PORT);
        let configured = check_port(self.get_relay_server(String::new()), config::RELAY_PORT);
        // BetterDesk returns the WSS form of the configured relay on WS rendezvous.
        if relay != configured
            && !(use_ws() && relay == hbb_common::websocket::check_ws(&configured))
            && !is_reported_relay(&relay, now)
        {""",
        "configured WebSocket relay validation",
    )


def patch_admin(source):
    anchor = "        let nat_type = if interface.is_force_relay() {"
    source = replace_once(
        source, anchor, """        let try_ws_lan = use_ws()
            && matches!(&socket, Stream::WebSocket(_))
            && !interface.is_policy_relay()
            && !Config::is_proxy();
        let force_relay = interface.is_force_relay() && !try_ws_lan;
        let nat_type = if force_relay {""",
        "rendezvous transport setup",
    )
    source = replace_once(
        source,
        "            force_relay: interface.is_force_relay(),",
        "            force_relay,",
        "PunchHoleRequest relay policy",
    )
    anchor = """                            peer_addr = AddrMangle::decode(&ph.socket_addr);
                            feedback = ph.feedback;"""
    return replace_once(
        source, anchor, """                            peer_addr = AddrMangle::decode(&ph.socket_addr);
                            if try_ws_lan && is_local {
                                const WS_LAN_BUDGET_MS: u64 = 1_000;
                                let lan = hbb_common::timeout(WS_LAN_BUDGET_MS, async {
                                    let mut conn =
                                        connect_tcp_local(peer_addr, None, WS_LAN_BUDGET_MS).await?;
                                    let pk = Self::secure_connection(
                                        &peer, signed_id_pk.clone(), &key, &mut conn,
                                    ).await?;
                                    if !conn.is_secured() {
                                        bail!("LAN TCP peer handshake did not establish encryption");
                                    }
                                    Ok::<_, hbb_common::anyhow::Error>((conn, pk))
                                })
                                .await
                                .unwrap_or_else(|elapsed| Err(elapsed.into()));
                                let connection = match lan {
                                    Ok((conn, pk)) => {
                                        log::info!("WS LAN TCP handshake succeeded for {}", peer);
                                        (conn, true, pk, None, "TCP")
                                    }
                                    Err(err) => {
                                        log::warn!("WS LAN TCP failed: {}", err);
                                        let mut conn = Self::request_relay(
                                            &peer, relay_server, &rendezvous_server,
                                            !signed_id_pk.is_empty(), &key, &token, conn_type,
                                            &interface.get_switch_code(),
                                        ).await?;
                                        let pk = Self::secure_connection(
                                            &peer, signed_id_pk, &key, &mut conn,
                                        ).await?;
                                        (conn, false, pk, None, "WebSocket")
                                    }
                                };
                                return Ok((connection, (ph.feedback, rendezvous_server), true));
                            }
                            feedback = ph.feedback;""",
        "PunchHoleResponse LAN route",
    )


def patch(root):
    files = (
        ("libs/hbb_common/src/websocket.rs", patch_websocket),
        ("src/rendezvous_mediator.rs", patch_host),
        ("src/client.rs", patch_admin),
    )
    changes = []
    for relative, transform in files:
        path = root / relative
        changes.append((path, transform(path.read_text(encoding="utf-8"))))
    for path, source in changes:
        path.write_text(source, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, required=True)
    patch(parser.parse_args().root)

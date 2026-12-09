//! Minimal UPnP IGD port mapping for P3, built on the crate's existing `reqwest` and tokio so no
//! new dependency (and no `Cargo.lock` change) is needed. Best-effort and opt-in (`enable-upnp`):
//! every failure just returns `None` and the caller keeps its other candidates.

use hbb_common::{
    log,
    tokio::{self, net::UdpSocket},
};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

const SSDP_ADDR: &str = "239.255.255.250:1900";
const SSDP_ST: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";

fn tag(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

/// Ask the LAN for an IGD description URL via SSDP.
async fn discover() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let msg = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {SSDP_ST}\r\n\r\n"
    );
    let dst: SocketAddr = SSDP_ADDR.parse().ok()?;
    socket.send_to(msg.as_bytes(), dst).await.ok()?;
    let mut buf = [0u8; 2048];
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(400), socket.recv_from(&mut buf)).await
        {
            let text = String::from_utf8_lossy(&buf[..n]);
            for line in text.lines() {
                let t = line.trim();
                if t.len() >= 9 && t[..9].eq_ignore_ascii_case("location:") {
                    return Some(t[9..].trim().to_string());
                }
            }
        }
    }
    None
}

async fn soap(
    client: &reqwest::Client,
    control: &str,
    service: &str,
    action: &str,
    args: &str,
) -> Option<String> {
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"urn:schemas-upnp-org:service:{service}:1\">{args}</u:{action}></s:Body></s:Envelope>"
    );
    let resp = client
        .post(control)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header(
            "SOAPAction",
            format!("\"urn:schemas-upnp-org:service:{service}:1#{action}\""),
        )
        .body(body)
        .send()
        .await
        .ok()?;
    resp.text().await.ok()
}

fn control_url(base: &str, xml: &str) -> Option<String> {
    let base_url = reqwest::Url::parse(&tag(xml, "URLBase").unwrap_or_default())
        .or_else(|_| reqwest::Url::parse(base))
        .ok()?;
    let service = ["WANIPConnection", "WANPPPConnection"]
        .iter()
        .find_map(|s| xml.find(*s).map(|i| &xml[i..]))?;
    let cu = tag(service, "controlURL")?;
    if cu.starts_with("http") {
        Some(cu)
    } else {
        base_url.join(&cu).ok().map(|u| u.to_string())
    }
}

/// Map `local_port`/UDP to the same external port on the gateway and return the public address.
/// Returns `None` on any failure — the caller treats UPnP as a bonus, not a requirement.
pub async fn map_udp(local_ip: IpAddr, local_port: u16) -> Option<SocketAddr> {
    let location = discover().await?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
        .ok()?;
    let desc = client
        .get(&location)
        .send()
        .await
        .ok()?
        .text()
        .await
        .ok()?;
    let control = control_url(&location, &desc)?;
    let service = if desc.contains("WANIPConnection") {
        "WANIPConnection"
    } else {
        "WANPPPConnection"
    };
    let ext_resp = soap(&client, &control, service, "GetExternalIPAddress", "").await?;
    let ext_ip: IpAddr = tag(&ext_resp, "NewExternalIPAddress")?.parse().ok()?;
    if ext_ip.is_unspecified() || ext_ip.is_loopback() {
        return None;
    }
    let args = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{local_port}</NewExternalPort><NewProtocol>UDP</NewProtocol><NewInternalPort>{local_port}</NewInternalPort><NewInternalClient>{local_ip}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>RustDesk P2P</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>"
    );
    let _ = soap(&client, &control, service, "AddPortMapping", &args).await;
    log::info!("p2p: UPnP mapped udp {local_port} -> {ext_ip}:{local_port}");
    Some(SocketAddr::new(ext_ip, local_port))
}

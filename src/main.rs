use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::Command as StdCommand,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use colored::{Colorize, control};
use futures::{StreamExt, stream};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::Command as TokioCommand,
    time::timeout,
};

#[derive(Parser, Debug)]
#[command(
    name = "wifi-scanner",
    about = "Colorful local-network TCP scanner and lightweight device fingerprinter"
)]
struct Args {
    /// CIDR to scan, for example 192.168.1.0/24. Defaults to your local IPv4 /24.
    #[arg(short = 'n', long)]
    cidr: Option<String>,

    /// Ports to scan: "top", "all", or a comma/range list like "22,80,443,8000-8100".
    #[arg(short, long, default_value = "top")]
    ports: String,

    /// TCP connect timeout per port.
    #[arg(short = 't', long, default_value_t = 650)]
    timeout_ms: u64,

    /// Number of hosts to scan at the same time.
    #[arg(short = 'c', long, default_value_t = 128)]
    concurrency: usize,

    /// Disable colored output.
    #[arg(long)]
    no_color: bool,
}

#[derive(Debug)]
struct HostReport {
    ip: Ipv4Addr,
    mac: Option<String>,
    discovery: Vec<&'static str>,
    guess: String,
    ports: Vec<PortFinding>,
}

#[derive(Debug)]
struct PortFinding {
    port: u16,
    service: &'static str,
    banner: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    control::set_override(!args.no_color);

    let cidr = match args.cidr {
        Some(cidr) => cidr,
        None => default_cidr()?,
    };
    let (network, prefix) = parse_cidr(&cidr)?;
    let hosts = hosts_in_cidr(network, prefix)?;
    let ports = Arc::new(parse_ports(&args.ports)?);
    let timeout_duration = Duration::from_millis(args.timeout_ms);
    let concurrency = args.concurrency.max(1);

    println!(
        "{} {} hosts in {} with {} ports each",
        "Scanning".bold().cyan(),
        hosts.len().to_string().bold(),
        cidr.bold(),
        ports.len().to_string().bold()
    );
    println!(
        "{}",
        "Only scan networks you own or have permission to test.".yellow()
    );

    println!("{}", "Discovering live hosts with ping/ARP...".cyan());
    let pinged_hosts = discover_hosts(&hosts, timeout_duration, concurrency).await;
    let arp_table = arp_table();

    println!("{}", "Scanning TCP ports...".cyan());
    let mut reports = stream::iter(hosts)
        .map(|ip| {
            let ports = Arc::clone(&ports);
            let pinged = pinged_hosts.contains_key(&ip);
            let mac = arp_table.get(&ip).cloned();
            async move {
                let mut report = scan_host(ip, ports, timeout_duration).await;
                report.mac = mac;
                if pinged {
                    report.discovery.push("ping");
                }
                if report.mac.is_some() {
                    report.discovery.push("arp");
                }
                if !report.ports.is_empty() {
                    report.discovery.push("tcp");
                }
                if report.discovery.is_empty() {
                    None
                } else {
                    Some(report)
                }
            }
        })
        .buffer_unordered(concurrency)
        .filter_map(|report| async move { report })
        .collect::<Vec<_>>()
        .await;

    reports.sort_by_key(|report| u32::from(report.ip));
    print_reports(&reports);

    Ok(())
}

async fn scan_host(ip: Ipv4Addr, ports: Arc<Vec<u16>>, timeout_duration: Duration) -> HostReport {
    let mut findings = stream::iter(ports.iter().copied())
        .map(|port| async move { probe_port(ip, port, timeout_duration).await })
        .buffer_unordered(64)
        .filter_map(|finding| async move { finding })
        .collect::<Vec<_>>()
        .await;

    findings.sort_by_key(|finding| finding.port);
    let guess = guess_device(&findings);

    HostReport {
        ip,
        mac: None,
        discovery: Vec::new(),
        guess,
        ports: findings,
    }
}

async fn discover_hosts(
    hosts: &[Ipv4Addr],
    timeout_duration: Duration,
    concurrency: usize,
) -> HashMap<Ipv4Addr, bool> {
    stream::iter(hosts.iter().copied())
        .map(|ip| async move {
            if ping_host(ip, timeout_duration).await {
                Some((ip, true))
            } else {
                None
            }
        })
        .buffer_unordered(concurrency)
        .filter_map(|item| async move { item })
        .collect()
        .await
}

async fn ping_host(ip: Ipv4Addr, timeout_duration: Duration) -> bool {
    let wait_ms = timeout_duration.as_millis().clamp(100, 2_000).to_string();
    let ip = ip.to_string();

    #[cfg(target_os = "macos")]
    let args = vec!["-c", "1", "-W", wait_ms.as_str(), ip.as_str()];

    #[cfg(not(target_os = "macos"))]
    let args = vec!["-c", "1", "-W", "1", ip.as_str()];

    let Ok(output) = timeout(
        timeout_duration + Duration::from_millis(300),
        TokioCommand::new("ping").args(args).output(),
    )
    .await
    else {
        return false;
    };

    let Ok(output) = output else {
        return false;
    };

    ping_output_has_reply(&String::from_utf8_lossy(&output.stdout))
}

fn ping_output_has_reply(output: &str) -> bool {
    output.lines().any(|line| {
        let line = line.trim().to_lowercase();
        line.contains("1 packets received")
            || line.contains("1 packet received")
            || line.contains("1 received")
            || line.contains("bytes from")
    })
}

async fn probe_port(ip: Ipv4Addr, port: u16, timeout_duration: Duration) -> Option<PortFinding> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let mut stream = timeout(timeout_duration, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;

    let service = service_name(port);
    let banner = grab_banner(&mut stream, port, timeout_duration).await;

    Some(PortFinding {
        port,
        service,
        banner,
    })
}

async fn grab_banner(
    stream: &mut TcpStream,
    port: u16,
    timeout_duration: Duration,
) -> Option<String> {
    if is_http_port(port) {
        let _ = stream
            .write_all(b"HEAD / HTTP/1.0\r\nUser-Agent: wifi-scanner\r\n\r\n")
            .await;
    }

    let mut buffer = [0_u8; 1024];
    let read_timeout = timeout_duration.min(Duration::from_millis(700));
    let bytes_read = timeout(read_timeout, stream.read(&mut buffer))
        .await
        .ok()?
        .ok()?;

    if bytes_read == 0 {
        return None;
    }

    let banner = String::from_utf8_lossy(&buffer[..bytes_read])
        .lines()
        .take(3)
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");

    if banner.is_empty() {
        None
    } else {
        Some(banner.chars().take(180).collect())
    }
}

fn print_reports(reports: &[HostReport]) {
    if reports.is_empty() {
        println!(
            "\n{}",
            "No hosts with open TCP ports were found. Try --ports all or a wider timeout.".red()
        );
        return;
    }

    println!(
        "\n{} {}",
        "Found".bold().green(),
        format!("{} responsive hosts", reports.len()).bold()
    );

    for report in reports {
        println!(
            "\n{} {} {} {}",
            "Host".bold().blue(),
            report.ip.to_string().bold().white(),
            format!("({})", report.guess).bright_black(),
            format!("[{}]", report.discovery.join(",")).bright_black()
        );

        if let Some(mac) = &report.mac {
            println!("  {} {}", "MAC".purple(), mac);
        }

        for finding in &report.ports {
            let port = format!("{}/tcp", finding.port).green();
            let service = finding.service.yellow();
            match &finding.banner {
                Some(banner) => println!("  {:>9}  {:<12} {}", port, service, banner.dimmed()),
                None => println!("  {:>9}  {}", port, service),
            }
        }

        if report.ports.is_empty() {
            println!("  {}", "No open scanned TCP ports".bright_black());
        }
    }
}

fn parse_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow!("CIDR must look like 192.168.1.0/24"))?;
    let ip = ip
        .parse::<Ipv4Addr>()
        .with_context(|| format!("invalid IPv4 address in {cidr}"))?;
    let prefix = prefix
        .parse::<u8>()
        .with_context(|| format!("invalid prefix in {cidr}"))?;

    if prefix > 32 {
        bail!("CIDR prefix must be between 0 and 32");
    }

    Ok((ip, prefix))
}

fn hosts_in_cidr(network: Ipv4Addr, prefix: u8) -> Result<Vec<Ipv4Addr>> {
    let host_count = 1_u64 << (32 - prefix);
    if host_count > 65_536 {
        bail!("refusing to scan more than 65,536 addresses; choose a smaller CIDR");
    }

    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let start = u32::from(network) & mask;
    let end = start | !mask;

    let first = if prefix < 31 { start + 1 } else { start };
    let last = if prefix < 31 { end - 1 } else { end };

    Ok((first..=last).map(Ipv4Addr::from).collect())
}

fn default_cidr() -> Result<String> {
    let local_ip = local_ip_address::local_ip()
        .context("could not detect local IP; pass --cidr explicitly")?;

    let IpAddr::V4(ip) = local_ip else {
        bail!("detected an IPv6 address; pass an IPv4 --cidr explicitly");
    };

    let octets = ip.octets();
    Ok(format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]))
}

fn parse_ports(value: &str) -> Result<Vec<u16>> {
    if value.eq_ignore_ascii_case("top") {
        return Ok(common_ports());
    }

    if value.eq_ignore_ascii_case("all") {
        return Ok((1..=u16::MAX).collect());
    }

    let mut ports = Vec::new();
    for token in value
        .split(',')
        .map(str::trim)
        .filter(|token| !token.is_empty())
    {
        if let Some((start, end)) = token.split_once('-') {
            let start = parse_port(start)?;
            let end = parse_port(end)?;
            if start > end {
                bail!("invalid port range {token}");
            }
            ports.extend(start..=end);
        } else {
            ports.push(parse_port(token)?);
        }
    }

    ports.sort_unstable();
    ports.dedup();

    if ports.is_empty() {
        bail!("no ports selected");
    }

    Ok(ports)
}

fn parse_port(value: &str) -> Result<u16> {
    let port = value
        .parse::<u16>()
        .with_context(|| format!("invalid port {value}"))?;
    if port == 0 {
        bail!("port 0 is not valid for TCP scanning");
    }
    Ok(port)
}

fn service_name(port: u16) -> &'static str {
    match port {
        9 => "discard",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        80 | 8000 | 8080 | 8888 => "http",
        110 => "pop3",
        135 => "msrpc",
        139 => "netbios",
        143 => "imap",
        443 | 8443 => "https",
        445 => "smb",
        515 => "printer",
        548 => "afp",
        554 => "rtsp",
        631 => "ipp",
        993 => "imaps",
        995 => "pop3s",
        1900 => "upnp",
        1883 => "mqtt",
        2100 => "amiganetfs",
        3306 => "mysql",
        3389 => "rdp",
        3689 => "daap",
        5000 | 5001 | 7000 | 7100 => "airplay",
        5432 => "postgres",
        5555 => "adb",
        5672 => "amqp",
        5900 => "vnc",
        8008 | 8009 => "chromecast",
        8123 => "home-assistant",
        22000 => "syncthing",
        32400 => "plex",
        57621 => "spotify",
        62078 => "iphone-sync",
        9100 => "jetdirect",
        _ => "unknown",
    }
}

fn is_http_port(port: u16) -> bool {
    matches!(port, 80 | 8000 | 8008 | 8080 | 8123 | 8888 | 32400 | 57621)
}

fn guess_device(findings: &[PortFinding]) -> String {
    let has = |port| findings.iter().any(|finding| finding.port == port);
    let banners = findings
        .iter()
        .filter_map(|finding| finding.banner.as_deref())
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();

    if findings.is_empty() {
        "live host".to_string()
    } else if has(9100) || has(631) || has(515) {
        "printer".to_string()
    } else if has(554) || has(8008) || has(8009) || has(32400) || has(57621) {
        "camera / media device".to_string()
    } else if has(8123) || has(1883) {
        "smart home / IoT device".to_string()
    } else if has(5555) {
        "android device".to_string()
    } else if has(445) || has(139) || has(3389) {
        "windows / smb device".to_string()
    } else if has(62078) || has(548) || has(5000) || has(7000) || banners.contains("airplay") {
        "apple device".to_string()
    } else if has(53) && (has(80) || has(443) || has(8080)) {
        "router / access point".to_string()
    } else if banners.contains("router") || banners.contains("openwrt") {
        "router / embedded linux".to_string()
    } else if has(22) {
        "linux / unix device".to_string()
    } else if has(80) || has(443) || has(8080) || has(8443) {
        "web-enabled device".to_string()
    } else {
        "unknown device".to_string()
    }
}

fn common_ports() -> Vec<u16> {
    vec![
        9, 21, 22, 23, 25, 53, 67, 68, 80, 110, 135, 139, 143, 443, 445, 515, 548, 554, 587, 631,
        993, 995, 1883, 1900, 2100, 3306, 3389, 3689, 5000, 5001, 5432, 5555, 5672, 5900, 7000,
        7100, 8000, 8008, 8009, 8080, 8123, 8443, 8888, 9100, 22000, 32400, 57621, 62078,
    ]
}

fn arp_table() -> HashMap<Ipv4Addr, String> {
    let Ok(output) = StdCommand::new("arp").arg("-a").output() else {
        return HashMap::new();
    };

    if !output.status.success() {
        return HashMap::new();
    }

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(parse_arp_line)
        .collect()
}

fn parse_arp_line(line: &str) -> Option<(Ipv4Addr, String)> {
    let ip_start = line.find('(')? + 1;
    let ip_end = line[ip_start..].find(')')? + ip_start;
    let ip = line[ip_start..ip_end].parse().ok()?;

    let at_marker = " at ";
    let mac_start = line.find(at_marker)? + at_marker.len();
    let mac_end = line[mac_start..]
        .find(' ')
        .map(|offset| mac_start + offset)
        .unwrap_or(line.len());
    let mac = line[mac_start..mac_end].to_string();

    if !is_valid_mac(&mac) {
        return None;
    }

    Some((ip, mac))
}

fn is_valid_mac(value: &str) -> bool {
    let parts = value.split(':').collect::<Vec<_>>();
    parts.len() == 6
        && parts.iter().all(|part| {
            part.len() <= 2 && !part.is_empty() && part.chars().all(|c| c.is_ascii_hexdigit())
        })
}

# Privacy – IPTrustLab Scope

**Your observations stay in your browser. You decide when a network check starts.**

IPTrustLab Scope analyzes browser and website signals on your device. It does not require an account or send background analytics or telemetry. Some optional measurements need an external test server. Before you use them, here is exactly what they receive.

## Local observations and storage

The extension identifies known service indicators, reads browser and device values and, when enabled, observes browser-query patterns. To relate requests to these patterns it processes request metadata such as target, method, initiator, time and size. It evaluates request body information for size, extracts cookie names and checks relevant response headers against its local signatures. It does not retain request body contents or cookie values as part of these findings. Some observations, including tab findings, the session log and the last connection result, use browser session storage or temporary memory.

Preferences, tutorial progress and rule overrides are stored locally. If you choose to save a profile snapshot, its measured browser and connection details (including the last measured IP address and ASN, if present) remain on the device until removed or replaced; the current version keeps up to ten. The site overview is held temporarily in memory. You can clear saved snapshots and the connection result in Details & tools. Export buttons copy the chosen results to your clipboard; sharing them elsewhere is up to you.

## Network checks — only when you initiate them

1. **Connection check:** A request goes to the IP server selected in your settings (default: `https://iptrustlab.com/api/ip.php`). The server receives your connection's source IP and ordinary HTTP request information. It returns IP and network information. If the optional WebRTC IP check is enabled, your browser also sends a STUN request to the configured STUN server (default: `stun:130.162.57.91:3478`), which can observe the source IP of that connection. Browser and connection signals are compared locally.
2. **Proxy Check:** Your entered proxy lines, including any usernames and passwords, and the chosen protocol are sent to the configured proxy check endpoint (default: `https://proxy.iptrustlab.de/proxy`). The server needs those details to attempt the proxy connection and return reachability, exit IP and latency. Reachable exit IPs are then looked up via the configured IP check endpoint (default: `https://iptrustlab.com/api/ip.php`) to display location, network/ASN, classification and abuse list status (without sending proxy credentials to the IP lookup endpoint). Before clicking “Check proxies”, Details & tools displays both currently configured servers. Hiding logins in the results only masks their display; it does not remove them from the proxy request or the input field. The extension does not write proxy inputs to persistent storage; inputs and results remain only in the open Details & tools tab's memory.
3. **Connection fingerprint:** The browser contacts `https://proxy.iptrustlab.de:8443/fp`. The server sees the source IP and connection/request characteristics, including observed TLS and HTTP/2 characteristics, and returns the available measurements.
4. **Browser & HTTP header comparison:** A request goes to `https://iptrustlab.com/api/headers.php`. The server receives the source IP and actual HTTP headers and returns relevant values. Comparison with locally read JavaScript values is performed on your device.

### Verified server handling for `proxy.iptrustlab.de/proxy`
**We measure. We don't remember.** Our verified proxy check service (`https://proxy.iptrustlab.de/proxy`) runs without Caddy access logs, with systemd `StandardOutput=null`, `StandardError=null`, `ProtectSystem=strict`, `LimitCORE=0`, and suppressed application logging. Submitted proxy lines, credentials and results are processed in volatile memory and not written to logs or disk. This no-log commitment applies exclusively to our verified check service (`https://proxy.iptrustlab.de/proxy`), not to custom proxy or IP endpoints configured by you (their own privacy and logging rules apply) and not to the website hosting service.

These HTTP checks use request settings that omit browser credentials (such as cookies) and referrer and request no caching. You can change the IP, STUN and proxy check servers in the settings; use only servers you trust, and use HTTPS for proxy credentials. The full scan link opens `iptrustlab.com` in a separate tab and is subject to that site's own privacy information (`https://iptrustlab.com/privacy.html`).

## Why these permissions?

- **Storage:** Keeps local preferences, tutorial state, rule overrides, optional saved snapshots, and temporary session results.
- **Privacy:** Reads browser privacy settings and applies optional WebRTC restrictions when you choose.
- **Web request:** Inspects request metadata, cookie names and relevant headers to identify service indicators and relate observed requests to browser-query patterns.
- **Scripting and website access:** Enables observation on supported pages and optional in-page fingerprint monitoring. Websites may be able to notice inserted page notices and monitoring; the extension does not promise invisibility.

# Building a Zero-Trust mTLS Proxy Architecture for Enterprise Device Fleets

## Introduction

In today's enterprise environments, securing communication between client applications and backend services is paramount. However, many legacy applications lack native TLS support, and retrofitting them with mutual TLS (mTLS) authentication can be complex and time-consuming. 

This post describes a clever solution: using Ghostunnel as a transparent mTLS proxy to secure these connections without modifying existing applications. We'll explore how to implement this architecture across fleets of macOS and Windows devices managed by Jamf and Intune respectively.

## The Challenge

Consider a typical enterprise scenario:
- Thousands of devices running various client applications
- Backend services requiring strong authentication
- Legacy applications that only speak HTTP
- Need for certificate-based device identity
- Requirement for centralized management and compliance

Traditional approaches would require:
- Modifying each application to support TLS
- Managing certificates within each application
- Dealing with different TLS implementations across platforms

## The Solution: mTLS Proxy Architecture

Instead of modifying applications, we introduce a proxy layer using [Ghostunnel](https://github.com/ghostunnel/ghostunnel), an open-source SSL/TLS proxy with mutual authentication support.

### Architecture Overview

```
┌─────────────────┐      HTTP      ┌─────────────────┐      mTLS      ┌─────────────────┐
│   Chef Client   │ ─────────────> │   Ghostunnel    │ ─────────────> │     Backend     │
│                 │                │ localhost:9999  │                │  Server :8443   │
└─────────────────┘                └─────────────────┘                └─────────────────┘
                                            │
                                            │ Reads
                                            ▼
                                   ┌─────────────────┐
                                   │   Certificate   │
                                   │      Store      │
                                   └─────────────────┘
```

### Key Components

1. **Client Applications**: Continue using plain HTTP to localhost
2. **Ghostunnel**: Handles all TLS complexity and certificate management
3. **Certificate Store**: Platform-native certificate storage
4. **MDM Platform**: Manages certificate lifecycle and deployment

## Implementation Guide

### Prerequisites

- Jamf Pro for macOS management
- Microsoft Intune for Windows management
- Certificate Authority (CA) infrastructure
- Ghostunnel binaries for both platforms, version 1.11.0 or later. Run `ghostunnel --version` and look for `keychain: true`, which means the binary can read certificates from the macOS keychain or the Windows certificate store

The examples use `--keychain-issuer "Company Device CA"` to pick the certificate. Replace that with the Common Name of the CA that issues your device certificates. The same setting then works on every machine, and if there are several matches, Ghostunnel uses the one that expires last.

### macOS Implementation (Jamf)

#### 1. Package Creation

First, create a package containing Ghostunnel and its LaunchDaemon:

```bash
#!/bin/bash
# build-ghostunnel-pkg.sh

PACKAGE_VERSION="1.0.0"
INSTALL_DIR="/usr/local/bin"
DAEMON_DIR="/Library/LaunchDaemons"

# Create package structure
mkdir -p ghostunnel-pkg/usr/local/bin
mkdir -p ghostunnel-pkg/Library/LaunchDaemons
mkdir -p ghostunnel-pkg/private/etc/ghostunnel

# Copy binary and the CA certificate that signed the backend's certificate
cp ghostunnel ghostunnel-pkg/usr/local/bin/
cp ca.crt ghostunnel-pkg/private/etc/ghostunnel/

# Create LaunchDaemon
cat > ghostunnel-pkg/Library/LaunchDaemons/com.company.ghostunnel.plist << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.company.ghostunnel</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/ghostunnel</string>
        <string>client</string>
        <string>--listen</string>
        <string>localhost:9999</string>
        <string>--target</string>
        <string>backend.company.com:8443</string>
        <string>--keychain-issuer</string>
        <string>Company Device CA</string>
        <string>--cacert</string>
        <string>/etc/ghostunnel/ca.crt</string>
        <string>--timed-reload</string>
        <string>5m</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardErrorPath</key>
    <string>/var/log/ghostunnel.err</string>
    <key>StandardOutPath</key>
    <string>/var/log/ghostunnel.out</string>
</dict>
</plist>
EOF

# Build package
pkgbuild --root ghostunnel-pkg \
         --identifier com.company.ghostunnel \
         --version $PACKAGE_VERSION \
         ghostunnel-$PACKAGE_VERSION.pkg
```

`--timed-reload` makes Ghostunnel look for a renewed certificate every five minutes. Without it, Ghostunnel keeps using the old certificate until it is restarted or sent a `SIGHUP`.

#### 2. Certificate Configuration Profile

Create a computer-level Configuration Profile in Jamf to deploy certificates. Run `uuidgen` twice to make your own values for the two `PayloadUUID` keys:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadType</key>
            <string>com.apple.security.scep</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadUUID</key>
            <string>REPLACE-WITH-UUIDGEN-1</string>
            <key>PayloadDisplayName</key>
            <string>Device Certificate</string>
            <key>PayloadIdentifier</key>
            <string>com.company.devicecert.scep</string>
            <key>PayloadContent</key>
            <dict>
                <key>URL</key>
                <string>https://scep.company.com/certsrv/mscep/mscep.dll</string>
                <key>Subject</key>
                <array>
                    <array>
                        <array>
                            <string>CN</string>
                            <string>$SERIALNUMBER</string>
                        </array>
                    </array>
                </array>
                <key>Keysize</key>
                <integer>2048</integer>
                <key>Key Type</key>
                <string>RSA</string>
                <key>Key Usage</key>
                <integer>5</integer>
                <!-- Ghostunnel isn't an Apple tool, so it needs this to use the key -->
                <key>AllowAllAppsAccess</key>
                <true/>
                <key>KeyIsExtractable</key>
                <false/>
            </dict>
        </dict>
    </array>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
    <key>PayloadIdentifier</key>
    <string>com.company.devicecert</string>
    <key>PayloadUUID</key>
    <string>REPLACE-WITH-UUIDGEN-2</string>
    <key>PayloadDisplayName</key>
    <string>Device Certificate</string>
    <key>PayloadScope</key>
    <string>System</string>
</dict>
</plist>
```

Two settings to make in the profile's SCEP payload once it's in Jamf Pro:

- **Challenge Type**: the URL above is a Microsoft SCEP server (NDES), which asks for a challenge password by default. Choose **Dynamic-Microsoft CA** and enter the server's admin address (`https://scep.company.com/certsrv/mscep_admin/`) and login, so each Mac gets its own password.
- **Redistribute Profile**: SCEP certificates don't renew themselves on a Mac. Set this to a number of days before the certificate expires, such as 30. Without it, the proxy stops working when the first certificate expires.

#### 3. Jamf Policy Setup

Create a policy that:
- Deploys the Ghostunnel package
- Is scoped to a smart group of Macs that already have the Configuration Profile. A policy can't install the profile, so give the profile its own scope
- Runs at enrollment and check-in
- Starts the service with `launchctl bootstrap system /Library/LaunchDaemons/com.company.ghostunnel.plist`. The package only copies the files, so without this it starts at the next reboot

Add an Extension Attribute to monitor the service:

```bash
#!/bin/bash
# launchctl list prints three columns: PID, last exit status, label.
# The PID is "-" when the job is loaded but not running.

read -r pid status _ < <(launchctl list | awk '$3 == "com.company.ghostunnel"')

if [ -z "$pid" ]; then
    echo "<result>Not Loaded</result>"
elif [ "$pid" = "-" ]; then
    echo "<result>Stopped (Exit: $status)</result>"
else
    echo "<result>Running</result>"
fi
```

### Windows Implementation (Intune)

#### 1. PowerShell Installation Script

Create a PowerShell script for deployment:

```powershell
# install-ghostunnel.ps1

param(
    [string]$InstallPath = "C:\Program Files\Ghostunnel",
    [string]$ServiceName = "GhostunnelProxy"
)

# Create installation directory
New-Item -ItemType Directory -Path $InstallPath -Force | Out-Null

# Copy binary and CA certificate (assume they're staged in Intune package)
Copy-Item -Path ".\ghostunnel.exe" -Destination $InstallPath -Force
Copy-Item -Path ".\ca.crt" -Destination $InstallPath -Force

# Install and start the Windows service. Everything after "--" is the proxy's
# own settings: Ghostunnel takes flags, not a configuration file.
& "$InstallPath\ghostunnel.exe" service install --service-name $ServiceName -- client `
    --listen localhost:9999 `
    --target backend.company.com:8443 `
    --keychain-issuer "Company Device CA" `
    --cacert "$InstallPath\ca.crt" `
    --timed-reload 5m `
    --eventlog

# If the service can't start, Ghostunnel removes it again. Tell Intune the install failed
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Set recovery options. "failureflag" applies them when Ghostunnel stops with
# an error, not only when it crashes
sc.exe failure $ServiceName reset= 86400 actions= restart/60000/restart/60000/restart/60000
sc.exe failureflag $ServiceName 1
```

The service runs as Local System, which can read certificates in the computer's own store. The certificate from step 2 has to be on the device before this script runs, or the install fails.

#### 2. Certificate Deployment via Intune

Configure a SCEP certificate profile in Intune with the certificate type set to **Device**. For **Root Certificate**, first create a trusted certificate profile with your root CA and assign it to the same devices. These are the other main settings to enter; Intune doesn't import this as a file:

```json
{
  "certificateProfileName": "DeviceCertificate",
  "subject": "CN={{DeviceName}}",
  "keySize": 2048,
  "keyUsage": ["DigitalSignature", "KeyEncipherment"],
  "extendedKeyUsage": ["Client Authentication (1.3.6.1.5.5.7.3.2)"],
  "certificateValidityPeriod": {
    "value": 1,
    "unit": "Years"
  },
  "renewalThresholdPercentage": 20,
  "scepServerUrls": ["https://scep.company.com/certsrv/mscep/mscep.dll"]
}
```

#### 3. Compliance Detection Script

```powershell
# detect-ghostunnel.ps1

try {
    $service = Get-Service -Name "GhostunnelProxy" -ErrorAction Stop
    
    if ($service.Status -eq "Running") {
        # Check certificate validity
        $certs = Get-ChildItem Cert:\LocalMachine\My | 
                 Where-Object { $_.Issuer -match "CN=Company Device CA" }
        
        $validCert = $certs | Where-Object { 
            $_.NotAfter -gt (Get-Date).AddDays(7) -and 
            $_.HasPrivateKey 
        }
        
        if ($validCert) {
            Write-Host "Ghostunnel is running with valid certificate"
            exit 0
        } else {
            Write-Host "Certificate is expired or missing"
            exit 1
        }
    } else {
        Write-Host "Ghostunnel service is not running"
        exit 1
    }
} catch {
    Write-Host "Ghostunnel service not found"
    exit 1
}
```

### Application Configuration

Update your applications to use the local proxy:

```ruby
# /etc/chef/client.rb
chef_server_url "http://localhost:9999"
node_name "device-name"
client_key "/etc/chef/client.pem"

# The connection is now proxied through Ghostunnel
# which handles mTLS to the actual Chef server
```

The backend sees `localhost:9999` as the host name. If it sends back full links or redirects to its own address, the application will follow them without the proxy, so test for that.

## Multi-Service Support

For multiple backend services, run separate Ghostunnel instances:

```bash
# Service 1: Chef
ghostunnel client \
  --listen localhost:9999 \
  --target chef.company.com:8443 \
  --keychain-issuer "Company Device CA"

# Service 2: Software Updates  
ghostunnel client \
  --listen localhost:9998 \
  --target updates.company.com:8443 \
  --keychain-issuer "Company Device CA"

# Service 3: Configuration
ghostunnel client \
  --listen localhost:9997 \
  --target config.company.com:8443 \
  --keychain-issuer "Company Device CA"
```

These leave out `--cacert`, so they trust any CA the operating system trusts. Add it to accept only your own.

## Monitoring and Observability

### Centralized Logging

Ghostunnel writes plain-text logs to standard output, and has no setting for sending them to a remote server. Point the log agent you already use at the right place on each platform:

- **macOS**: `/var/log/ghostunnel.out`, set by `StandardOutPath` in the LaunchDaemon.
- **Windows**: the Application event log, set by `--eventlog`. The source is the service name, `GhostunnelProxy`.

### Metrics Collection

Ghostunnel exposes Prometheus metrics on its status port:

```bash
ghostunnel client \
  --listen localhost:9999 \
  --target backend.company.com:8443 \
  --keychain-issuer "Company Device CA" \
  --status http://localhost:9090

curl http://localhost:9090/_metrics/prometheus
```

Without the `http://`, the status port uses HTTPS with the device certificate, which usually won't match the name `localhost`.

### Health Checks

The status port has a health check too. It makes a real TLS connection to the backend, and returns 200 if that works or 503 if it doesn't:

```bash
curl http://localhost:9090/_status
```

It can still return 200 when the backend rejects the device's certificate, because with TLS 1.3 that happens just after the connection is made. To catch that, and to check the application behind the tunnel, implement a small endpoint of your own. This one is for macOS, since it uses `pgrep`:

```go
// health-check-server.go
package main

import (
    "fmt"
    "net/http"
    "os/exec"
)

func healthCheck(w http.ResponseWriter, r *http.Request) {
    // Check if Ghostunnel is running
    cmd := exec.Command("pgrep", "-x", "ghostunnel")
    if err := cmd.Run(); err != nil {
        w.WriteHeader(http.StatusServiceUnavailable)
        fmt.Fprintf(w, "Ghostunnel not running")
        return
    }
    
    // Test backend connectivity
    resp, err := http.Get("http://localhost:9999/health")
    if err != nil {
        w.WriteHeader(http.StatusServiceUnavailable)
        fmt.Fprintf(w, "Backend unreachable")
        return
    }
    defer resp.Body.Close()
    if resp.StatusCode != http.StatusOK {
        w.WriteHeader(http.StatusServiceUnavailable)
        fmt.Fprintf(w, "Backend unhealthy")
        return
    }
    
    w.WriteHeader(http.StatusOK)
    fmt.Fprintf(w, "Healthy")
}

func main() {
    http.HandleFunc("/health", healthCheck)
    http.ListenAndServe("localhost:8080", nil)
}
```

## Security Considerations

### Checking the Backend's Identity

Ghostunnel always checks that the backend's certificate comes from a trusted CA and matches the host name in `--target`. To narrow that down, trust only your own CA and require a specific name:

```bash
ghostunnel client \
  --listen localhost:9999 \
  --target backend.company.com:8443 \
  --keychain-issuer "Company Device CA" \
  --cacert ca.crt \
  --verify-cn backend.company.com
```

This checks the name, so the backend can renew its certificate freely. It isn't certificate pinning. For a backend whose certificate no CA vouches for, `--verify-spki-pin` (1.11.1 or later) pins the key itself, but it replaces the CA, host name and expiry checks, and has to change whenever the backend's key does.

### Access Control

No firewall rule is needed to keep other machines out. In client mode, Ghostunnel refuses to listen on anything but the local machine unless you add `--unsafe-listen`:

```
$ ghostunnel client --listen 0.0.0.0:9999 ...
error: --listen must be unix:PATH, localhost:PORT, systemd:NAME or launchd:NAME (unless --unsafe-listen is set)
```

Listening on localhost doesn't control who uses the proxy on the device itself, though. Any program on the machine can connect to port 9999 and will reach the backend with the device's identity. The certificate proves which device is calling, not which application or person.

On macOS, if the application can connect to a Unix socket, have `launchd` create one that only the application's user can open. Under `Sockets` in the LaunchDaemon, add an entry with `SockPathName`, `SockPathOwner` (the user's numeric ID) and `SockPathMode` (`384`, which is `0600`). Then use `--listen launchd:NAME`, where `NAME` is that entry's key. A plain `--listen unix:PATH` won't do, because the socket would belong to root.

### Audit Logging

Ghostunnel logs every connection by default, including failures. There is nothing to turn on:

```
[11650] 2026/12/23 04:35:25.599551 opening pipe: tcp:127.0.0.1:51678 [no tls] <-> tcp:10.0.0.5:8443 [CN=backend.company.com]
[11650] 2026/12/23 04:35:25.645689 closed pipe: tcp:127.0.0.1:51678 [no tls] <-> tcp:10.0.0.5:8443 [CN=backend.company.com] [forwarded 78 bytes, returned 129 bytes, open 46ms]
```

These lines show when a connection was made and how much data it carried. They don't show which application made it or what it asked for, because Ghostunnel passes bytes through without reading them. To record which device made each request, log the client certificate's subject on the backend. Avoid `--quiet conns`, which turns these lines off.

## Benefits of This Architecture

1. **Zero Code Changes**: Legacy applications work without modification
2. **Centralized Certificate Management**: MDM platforms handle all certificate lifecycle
3. **Platform Agnostic**: Same architecture works on macOS and Windows
4. **Strong Authentication**: Every connection to the backend is mutually authenticated, as long as the backend requires a client certificate
5. **Compliance Ready**: Easy to audit and monitor all connections
6. **Scalable**: Add new services by spinning up additional proxy instances

## Troubleshooting

### Common Issues

#### Certificate Not Found
```bash
# macOS
security find-identity /Library/Keychains/System.keychain

# Windows
certutil -store My
```

#### Connection Refused
```bash
# Check if Ghostunnel is listening
netstat -an | grep 9999      # macOS
netstat -an | findstr 9999   # Windows

# Check logs
# macOS: /var/log/ghostunnel.out, or ghostunnel.err if it won't start
# Windows (PowerShell):
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='GhostunnelProxy'} -MaxEvents 20
```

#### Certificate Validation Failures
```bash
# Test certificate chain
openssl s_client -connect backend.company.com:8443 -showcerts -CAfile /etc/ghostunnel/ca.crt

# Verify client certificate (macOS; replace SERIALNUMBER with the Mac's serial number)
security find-certificate -c "SERIALNUMBER" -p /Library/Keychains/System.keychain | openssl x509 -text -noout
```

## Conclusion

This mTLS proxy architecture provides a robust, secure solution for enterprise environments. By leveraging Ghostunnel and native MDM capabilities, we can secure legacy applications without code changes while maintaining centralized control and visibility.

The architecture is particularly powerful because it:
- Requires no application modifications
- Leverages existing MDM infrastructure
- Provides strong mutual authentication
- Scales to thousands of devices
- Maintains compliance requirements

As organizations continue to adopt Zero Trust principles, this pattern becomes increasingly valuable for securing device-to-server communications at scale.

## Additional Resources

- [Ghostunnel Documentation](https://github.com/ghostunnel/ghostunnel)
- [Jamf SCEP Configuration](https://docs.jamf.com/jamf-pro/documentation/)
- [Intune Certificate Deployment](https://docs.microsoft.com/en-us/mem/intune/)
- [mTLS Best Practices](https://www.cloudflare.com/learning/access-management/what-is-mutual-tls/)

---

*Have you implemented a similar architecture? Share your experiences and lessons learned in the comments below!* 

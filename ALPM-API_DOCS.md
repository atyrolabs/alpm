# Atyro VPS Control Panel — Developer REST API Documentation
**Version:** 2.0 | **Protocol:** HTTP/1.1 & HTTP/2 (RESTful JSON) | **Live Events:** WebSocket (Socket.io)

---

## Table of Contents
1. [Overview & Architecture](#1-overview--architecture)
2. [Authentication & Authorization](#2-authentication--authorization)
3. [Granular Permission Scopes](#3-granular-permission-scopes)
4. [Security Policies (Anti-Abuse)](#4-security-policies-anti-abuse)
   - [IP Whitelist / CIDR Restriction](#ip-whitelist--cidr-restriction)
   - [Sliding Window Rate Limiting](#sliding-window-rate-limiting)
   - [Audit Trail Logging](#audit-trail-logging)
5. [Standard Request & Response Formats](#5-standard-request--response-formats)
   - [Success Response](#success-response)
   - [Error Response](#error-response)
   - [Proxmox Node Failure Handling](#proxmox-node-failure-handling)
6. [API Endpoints Reference](#6-api-endpoints-reference)
   - [6.1 System & Health](#61-system--health)
   - [6.2 Virtual Servers (VPS Lifecycle)](#62-virtual-servers-vps-lifecycle)
   - [6.3 VM Templates & Automated Provisioning](#63-vm-templates--automated-provisioning)
   - [6.4 Proxmox VE Nodes & Infrastructure](#64-proxmox-ve-nodes--infrastructure)
   - [6.5 User Management & Audit Logs](#65-user-management--audit-logs)
   - [6.6 API Keys Management](#66-api-keys-management)
   - [6.7 Centralized User Identity Mapping & Discord Bot](#67-centralized-user-identity-mapping--discord-bot)
7. [Developer Code Examples](#7-developer-code-examples)
   - [cURL (Bash)](#curl-bash)
   - [Python 3 (Requests SDK)](#python-3-requests-sdk)
   - [Node.js / JavaScript](#nodejs--javascript)
   - [PHP / WHMCS Billing Module](#php--whmcs-billing-module)
   - [Discord Bot Integration (discord.js & discord.py)](#discord-bot-integration-discordjs--discordpy)
8. [WebSocket Live Streams](#8-websocket-live-streams)

---

## 1. Overview & Architecture

The **Atyro VPS Control Panel API** provides programmatic access to manage virtual machines (KVM/QEMU) and containers (LXC) hosted across your Proxmox VE cluster nodes.

Developers can utilize this API to:
* Integrate automated VPS provisioning with billing platforms like **WHMCS**, **HostBill**, **Blesta**, or custom web shops.
* Perform automated server lifecycle actions (start, stop, reboot, reset, shutdown, wipe & reinstall).
* Scale hardware specifications on the fly (RAM, CPU cores, Disk size).
* Manage IP pools and subnets allocated to VM templates.
* Monitor real-time node health, cluster capacity, and VM telemetry.

### Base URL
```http
http://<YOUR_PANEL_DOMAIN_OR_IP>:3000/api
```
*(Or `https://<YOUR_PANEL_DOMAIN>/api` if routed via reverse proxy or Cloudflare Tunnel)*

---

## 2. Authentication & Authorization

All API endpoints (except public `/api/health` and `/api/settings`) require a valid API key.

API keys are prefixed with `atyro_live_` followed by a secure 64-character hexadecimal token:
```text
atyro_live_9a7d3c01bf890e...e8524a1b0923
```

### Passing the API Key
You can authenticate using any of the following methods (in order of preference):

#### 1. Bearer Token in `Authorization` Header (Recommended)
```http
Authorization: Bearer atyro_live_YOUR_SECRET_KEY
```

#### 2. Custom Header `X-API-Key`
```http
X-API-Key: atyro_live_YOUR_SECRET_KEY
```

#### 3. URL Query Parameter
```http
GET /api/dashboard?api_key=atyro_live_YOUR_SECRET_KEY
```

> **Note:** API key requests bypass browser-based CSRF checks automatically. You do **not** need to send `x-csrf-token` when authenticating via API keys.

---

## 3. Granular Permission Scopes

When creating an API key, administrators can assign either **Full Access (`*`)** or fine-grained capabilities:

| Scope | Name | Allowed Capabilities |
| :--- | :--- | :--- |
| `*` | **Full Access (A-Z)** | Unrestricted control over all VPS, templates, nodes, users, and cluster tasks. |
| `vps:read` | **View VPS & Metrics** | List virtual machines (`/api/dashboard`), inspect runtime status, CPU/RAM/Disk metrics, hardware configs, snapshot lists, backup lists, and RRD performance graphs. |
| `vps:power` | **Power Operations** | Execute power actions: `start`, `stop`, `reboot`, `shutdown`, `reset`. |
| `vps:write` | **Manage & Resize VPS** | Create new VPS, modify hardware specs (CPU cores, RAM, Disk size), manage snapshots, trigger backups, and delete VMs. |
| `vps:reinstall` | **Reinstall OS** | Wipe primary disks and reinstall operating systems from available templates. |
| `templates:read` | **View Templates** | List LXC/QEMU templates and inspect allocated/available dedicated IP addresses. |
| `templates:deploy` | **Deploy from Templates**| Deploy new VPS from pre-configured templates with automatic dedicated IP allocation. |
| `templates:write` | **Manage Templates** | Create, edit, and delete templates, and manage assigned IP address pools. |
| `nodes:read` | **Inspect Nodes** | View connected Proxmox VE nodes, test connections, view storages, bridges, and ISO images. |
| `nodes:write` | **Manage Nodes** | Add new Proxmox nodes, edit node API tokens, and remove nodes from the panel. |
| `users:read` | **View Users** | List registered panel users and their assigned server counts. |
| `users:write` | **Manage Users** | Create user accounts, change passwords, change roles (`admin` or `user`), and disable accounts. |
| `identity:read` | **Identity Lookup & Permanent ID** | Query user profiles, permanent UUIDs, roles, and assigned VPS by Discord ID or provider ID. |
| `identity:write`| **Identity Linking & Verification** | Generate and verify single-use link codes, bind or unlink external Discord platform accounts. |
| `logs:read` | **Audit & Activity Logs** | View system security audit logs, Proxmox task histories, and cluster hardware totals. |
| `keys:manage` | **API Key Administration**| Generate, edit, revoke, or regenerate panel API keys. |

---

## 4. Security Policies (Anti-Abuse)

### IP Whitelist / CIDR Restriction
Each API key can be locked down to specific client IP addresses or CIDR subnets:
* Single IP: `203.0.113.15`
* CIDR Subnet: `192.168.1.0/24`, `10.0.0.0/8`
* Multiple IPs: Separate by comma or new lines (`1.2.3.4, 5.6.7.8/24`)
* Any IP: Leave blank or set to `0.0.0.0/0`

If an unauthorized IP attempts to call the API using a valid token, the request is immediately blocked with HTTP `403 Forbidden`:
```json
{
  "error": "Access denied: IP 198.51.100.42 is not authorized by this API key's whitelist policy."
}
```

### Sliding Window Rate Limiting
API keys can have custom rate limits (e.g. 60, 120, 300, 600, or 1000 requests per minute). Every response includes tracking headers:

```http
HTTP/1.1 200 OK
X-RateLimit-Limit: 120
X-RateLimit-Remaining: 119
X-RateLimit-Reset: 58
```

If the threshold is exceeded within the 60-second window:
```http
HTTP/1.1 429 Too Many Requests
Retry-After: 32

{
  "error": "API rate limit exceeded (120 req/min). Try again in 32s.",
  "retry_after": 32
}
```

### Audit Trail Logging
Every mutation triggered by an API key is automatically written to the audit log table:
```text
[API: WHMCS Billing System] Executed reboot on VPS #12 (VMID 105)
```

---

## 5. Standard Request & Response Formats

All requests with a body must include:
```http
Content-Type: application/json
```

### Success Response
```json
{
  "ok": true,
  "message": "Operation completed successfully.",
  "data": { ... }
}
```

### Error Response
```json
{
  "error": "Detailed description of the issue."
}
```

### Proxmox Node Failure Handling
If an underlying Proxmox node is unreachable or times out (15s threshold), the API returns a structured `502 Bad Gateway` error instead of a generic crash:
```json
{
  "error": "Proxmox Node \"v2-PVE\" timed out (162.141.0.231 not responding within 15s).",
  "is_node_down": true,
  "node_name": "v2-PVE",
  "node_host": "162.141.0.231",
  "reason": "timeout"
}
```

---

## 6. API Endpoints Reference

### 6.1 System & Health

#### Get Current Authenticated Profile
* **Endpoint:** `GET /api/me`
* **Required Scope:** Any valid API key
* **Response Example:**
```json
{
  "user": {
    "id": 1,
    "username": "admin",
    "email": "admin@example.com",
    "role": "admin",
    "active": true
  },
  "auth_type": "api_key",
  "api_key": {
    "id": 3,
    "name": "Production WHMCS",
    "scopes": "*",
    "rate_limit": 120
  }
}
```

#### Health Check
* **Endpoint:** `GET /api/health`
* **Auth:** Public
* **Response Example:**
```json
{
  "status": "healthy",
  "uptime": 86420,
  "timestamp": "2026-11-17T11:00:00.000Z"
}
```

#### Node Cluster Health Overview
* **Endpoint:** `GET /api/nodes/health`
* **Required Scope:** `nodes:read` or `*`
* **Response Example:**
```json
{
  "ok": true,
  "nodes": [
    { "id": 2, "name": "PVE-03", "host": "8.243.208.38", "status": "online", "reason": null },
    { "id": 3, "name": "v2-PVE", "host": "162.141.0.231", "status": "offline", "reason": "timeout" }
  ]
}
```

---

### 6.2 Virtual Servers (VPS Lifecycle)

#### 1. List All Virtual Servers
* **Endpoint:** `GET /api/dashboard`
* **Required Scope:** `vps:read` or `*`
* **Description:** Retrieves all virtual machines (KVM) and containers (LXC) in the panel with live status, specs, IP addresses, and assigned users.
* **Response Example:**
```json
{
  "servers": [
    {
      "id": 12,
      "name": "Production-Database",
      "vmid": 105,
      "type": "qemu",
      "node_id": 2,
      "node_name": "PVE-03",
      "user_id": 1,
      "owner_name": "admin",
      "cores": 4,
      "memory": 4096,
      "disk": 80,
      "ip_address": "8.243.208.50",
      "status": "running",
      "cpu": 0.125,
      "uptime": 128500
    }
  ]
}
```

#### 2. Get Live VPS Status & Metrics
* **Endpoint:** `GET /api/servers/:id/status`
* **Required Scope:** `vps:read` or `*`
* **Parameters:** `:id` — Server database ID (e.g. `12`)
* **Response Example:**
```json
{
  "status": "running",
  "cpu": 0.082,
  "mem": 1845493760,
  "maxmem": 4294967296,
  "disk": 21474836480,
  "maxdisk": 85899345920,
  "uptime": 98520,
  "netin": 45192837,
  "netout": 12938471
}
```

#### 3. Get Full Proxmox Hardware Config
* **Endpoint:** `GET /api/servers/:id/config`
* **Required Scope:** `vps:read` or `*`
* **Response Example:**
```json
{
  "config": {
    "boot": "order=scsi0;ide2;net0",
    "cores": 4,
    "memory": 4096,
    "scsi0": "local-lvm:vm-105-disk-0,size=80G",
    "net0": "virtio=BC:24:11:80:01:22,bridge=vmbr0,firewall=1",
    "ostype": "l26"
  }
}
```

#### 4. Execute Power Action
* **Endpoint:** `POST /api/servers/:id/action`
* **Required Scope:** `vps:power`, `vps:write`, or `*`
* **Request Body:**
```json
{
  "action": "reboot"
}
```
* **Allowed Actions:**
  * `start` — Powers on the virtual server.
  * `stop` — Immediate hard ACPI power off.
  * `shutdown` — Graceful OS ACPI shutdown.
  * `reboot` — Graceful OS reboot.
  * `reset` — Immediate hard hardware reset.
* **Response Example:**
```json
{
  "ok": true,
  "message": "Power action 'reboot' initiated successfully.",
  "status": "running"
}
```

#### 5. Resize Hardware Specs
* **Endpoint:** `POST /api/servers/:id/resize`
* **Required Scope:** `vps:write` or `*`
* **Request Body:**
```json
{
  "cores": 6,
  "memory": 8192,
  "diskSize": 120
}
```
* **Field Details:**
  * `cores` *(number)*: Number of vCPU cores.
  * `memory` *(number)*: Memory size in **Megabytes (MB)** (e.g. `8192` = 8 GB).
  * `diskSize` *(number, optional)*: Total new primary disk size in **Gigabytes (GB)** (Proxmox will automatically expand the virtual disk image).
* **Response Example:**
```json
{
  "ok": true,
  "message": "VPS specifications updated successfully. Cores: 6, RAM: 8192MB, Disk: 120GB."
}
```

#### 6. One-Click Suspend VPS (Billing & Admin Suspension)
* **Endpoint:** `POST /api/servers/:id/suspend`
* **Required Scope:** `vps:write` or `*`
* **Description:** Powers off the virtual machine immediately on Proxmox VE, marks `is_suspended = 1`, and locks the user out from starting, rebooting, console access, or reinstalling.
* **Request Body:**
```json
{
  "reason": "Overdue billing invoice #10842"
}
```
* **Response Example:**
```json
{
  "ok": true,
  "is_suspended": 1,
  "powered_down": true,
  "message": "VPS \"Production-Database\" (VMID 105) suspended successfully. Virtual machine powered off."
}
```

#### 7. One-Click Unsuspend VPS
* **Endpoint:** `POST /api/servers/:id/unsuspend`
* **Required Scope:** `vps:write` or `*`
* **Description:** Clears the suspension lock and restores full user power and terminal controls.
* **Request Body:** `{}`
* **Response Example:**
```json
{
  "ok": true,
  "is_suspended": 0,
  "message": "VPS \"Production-Database\" (VMID 105) unsuspended successfully. User access restored."
}
```


#### 8. Renew & Extend VPS Plan (Auto-Unsuspend)
* **Endpoint:** `POST /api/servers/:id/renew`
* **Required Scope:** `vps:power`, `vps:write`, or `*`
* **Description:** Extends the active duration/expiration date of a virtual server. If the VPS is currently suspended due to expiration or manual administrative suspension, renewing automatically unsuspends the VPS and restores full power controls!
* **Request Body Options:**
```json
{
  "days": 30,
  "auto_unsuspend": true
}
```
Or specify months:
```json
{
  "months": 3,
  "auto_unsuspend": true
}
```
Or set to Lifetime (never expires):
```json
{
  "lifetime": true,
  "auto_unsuspend": true
}
```
Or specify an exact ISO expiration date:
```json
{
  "expires_at": "2027-01-01T00:00:00.000Z",
  "auto_unsuspend": true
}
```
* **Response Example:**
```json
{
  "ok": true,
  "message": "VPS \"Production-Database\" renewed successfully! New expiration date: 12/18/2026, 3:30:00 PM. Server was automatically unsuspended and restored.",
  "auto_unsuspended": true,
  "new_expires_at": "2026-12-18T10:00:00.000Z",
  "days_added": 30,
  "server": {
    "id": 5,
    "name": "Production-Database",
    "expires_at": "2026-12-18T10:00:00.000Z",
    "duration_days": 30,
    "is_expired": 0,
    "days_left": 30,
    "expiry_status": "active",
    "is_suspended": 0
  }
}
```

#### 8. Reinstall Operating System
* **Endpoint:** `POST /api/servers/:id/reinstall`
* **Required Scope:** `vps:reinstall`, `vps:write`, or `*`
* **Request Body:**
```json
{
  "templateId": 3,
  "password": "StrongRootPassword2026!",
  "hostname": "vps.myclientdomain.com",
  "sshKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG..."
}
```
* **Response Example:**
```json
{
  "ok": true,
  "message": "Operating system reinstalled successfully."
}
```

#### 7. Delete / Destroy Virtual Server (Proxmox VE Purge & Wipe)
* **Endpoint:** `DELETE /api/servers/:id` (or `DELETE /api/admin/servers/:id`)
* **Required Scope:** `servers:delete`, `vps:write`, `admin`, or `*` (Administrator privileges required)
* **Description:** Stops the virtual guest (if running), executes permanent destruction on Proxmox VE with optional job purge and unreferenced disk destruction, releases assigned dedicated IP address back to the template pool, and cleans up panel database records.
* **Request Body / Query Parameters:**
  * `purge` *(boolean|integer, optional, default: 1)*: Purge from job configurations (backup jobs, replication schedules, High Availability resources).
  * `destroy-unreferenced-disks` or `destroy_unreferenced_disks` *(boolean|integer, optional, default: 1)*: Destroy unreferenced virtual disks and orphaned volumes owned by guest.
  * `confirm_vmid` *(integer|string, optional)*: Safety verification VMID.
  * `force` *(boolean, optional, default: false)*: Force remove panel database record and release IP even if Proxmox VE node is unreachable.
* **Payload Example:**
```json
{
  "purge": 1,
  "destroy-unreferenced-disks": 1,
  "confirm_vmid": 105
}
```
* **Response Example (200 OK):**
```json
{
  "ok": true,
  "message": "Virtual server #105 (ubuntu-prod-01) was permanently destroyed and deleted from Proxmox VE.",
  "vmid": 105,
  "name": "ubuntu-prod-01",
  "type": "qemu",
  "node": "proxmox-01",
  "upid": "UPID:proxmox-01:00002A3C:0004BF21:6559C3E1:qmdestroy:105:root@pam:",
  "purge": true,
  "destroy_unreferenced_disks": true,
  "pve_warning": null
}
```

#### 8. Generate Web Terminal / Console Ticket
* **Endpoint:** `POST /api/servers/:id/termproxy`
* **Required Scope:** `vps:write` or `*`
* **Description:** Generates a secure temporary VNC/xterm.js ticket from Proxmox VE for embedding a live web console.
* **Response Example:**
```json
{
  "ok": true,
  "ticket": "PVE:vncproxy:6745...==",
  "port": "5900",
  "user": "root@pam",
  "node": "PVE-03"
}
```

#### 9. Snapshots Management
* **List Snapshots:** `GET /api/servers/:id/snapshots`
* **Create Snapshot:** `POST /api/servers/:id/snapshots`
  ```json
  {
    "snapname": "before_upgrade",
    "description": "State before kernel upgrade",
    "vmstate": true
  }
  ```
* **Rollback Snapshot:** `POST /api/servers/:id/snapshots/:name/rollback`
* **Delete Snapshot:** `DELETE /api/servers/:id/snapshots/:name`

#### 10. Proxmox VZDump Backups Management
* **List Backups:** `GET /api/servers/:id/backups`
* **Trigger Immediate Backup:** `POST /api/servers/:id/backups`
  ```json
  {
    "storage": "local",
    "mode": "snapshot",
    "compress": "zstd"
  }
  ```
* **Restore from Backup:** `POST /api/servers/:id/backups/restore`
  ```json
  {
    "volid": "local:backup/vzdump-qemu-105-2026_11_17-10_00_00.vma.zst"
  }
  ```

---

### 6.3 VM Templates & Automated Provisioning

The template system is built for automated hosting operations. It bundles Proxmox OS images with dedicated IP pools, allowing instantaneous 1-click or API-driven provisioning.

#### 1. List Templates
* **Endpoint:** `GET /api/admin/templates`
* **Required Scope:** `templates:read` or `*`
* **Response Example:**
```json
{
  "templates": [
    {
      "id": 1,
      "name": "Ubuntu 24.04 LTS (KVM)",
      "type": "qemu",
      "node_id": 2,
      "node_name": "PVE-03",
      "cores": 2,
      "memory": 4096,
      "disk": 40,
      "template_source": "local:iso/ubuntu-24.04-live-server-amd64.iso",
      "storage": "local-lvm",
      "bridge": "vmbr0",
      "total_ips": 10,
      "available_ips": 7,
      "used_ips": 3
    }
  ]
}
```

#### 2. Get Template Details & IP Pool
* **Endpoint:** `GET /api/admin/templates/:id`
* **Required Scope:** `templates:read` or `*`
* **Response Example:**
```json
{
  "template": {
    "id": 1,
    "name": "Ubuntu 24.04 LTS (KVM)",
    "type": "qemu",
    "cores": 2,
    "memory": 4096,
    "disk": 40,
    "ip_pool": [
      { "id": 101, "ip": "8.243.208.51", "cidr": "24", "gateway": "8.243.208.1", "status": "available", "assigned_vmid": null },
      { "id": 102, "ip": "8.243.208.52", "cidr": "24", "gateway": "8.243.208.1", "status": "assigned", "assigned_vmid": 105 }
    ]
  }
}
```

#### 3. One-Click Provision VPS from Template (WHMCS Compatible)
* **Endpoint:** `POST /api/admin/templates/:id/deploy`
* **Required Scope:** `templates:deploy`, `templates:write`, or `*`
* **Parameters:** `:id` — Template ID
* **Request Body:**
```json
{
  "userId": 2,
  "name": "client-vps-01",
  "hostname": "srv1.example.com",
  "password": "SecureClientRootPassword123!",
  "sshKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...",
  "templateSource": "custom-override-if-applicable",
  "cores": 4,
  "memory": 4096,
  "disk_size": 50,
  "duration_days": 30
}
```
* **Optional Hardware Customization Parameters:**
  Omit these to use the template's configured defaults, or pass custom values at deploy time:
  * `cores` (also accepts `cpu_cores`, `cpuCores`, `vcpus`, or numeric `cpu`): Override CPU cores (`1`–`128`).
  * `memory` (also accepts `ram`, `memory_mb`, `ram_mb`, or `ram_gb`/`memory_gb`): Override RAM in MB (`128`–`1048576`) or string like `"4G"`.
  * `disk_size` (also accepts `diskSize`, `disk`, `disk_gb`, or `diskGb`): Override Disk size in GB (`1`–`50000`). *(Note: for QEMU templates, Proxmox only supports expanding disks above the base cloned template disk image.)*
  * `sockets`, `swap` (LXC), `balloon` (QEMU), `storage`, `bridge`: Optional overrides for sockets, swap, ballooning, storage pool, and network bridge.
* **What Happens Automatically:**
  1. Panel claims the next available IP address from the template's IP pool.
  2. Queries Proxmox cluster for next free VMID (e.g. `109`).
  3. If LXC template image is not yet cached locally on Proxmox storage, panel downloads it automatically via Proxmox storage appliance API.
  4. Deploys the VM / container with template defaults or your customized CPU, RAM, Disk, and IP configuration.
  5. Registers server in panel database and assigns it to `userId`.
* **Response Example:**
```json
{
  "ok": true,
  "id": 15,
  "vmid": 109,
  "name": "client-vps-01",
  "type": "qemu",
  "ip": "8.243.208.53",
  "cidr": "24",
  "gateway": "8.243.208.1",
  "cores": 4,
  "memory": 4096,
  "disk_size": 50,
  "disk": 50,
  "customized": true,
  "message": "QEMU instance \"client-vps-01\" (VMID 109) deployed successfully (4 vCPU · 4096 MB RAM · 50 GB Disk · IP 8.243.208.53)!",
  "server": {
    "id": 15,
    "vmid": 109,
    "name": "client-vps-01",
    "type": "qemu",
    "ip_address": "8.243.208.53",
    "node": "PVE-03",
    "cores": 4,
    "memory": 4096,
    "disk": 50,
    "status": "running",
    "expires_at": "2026-12-18T10:00:00.000Z",
    "duration_days": 30
  }
}
```

#### 4. Add IPs to Template Pool
* **Endpoint:** `POST /api/admin/templates/:id/ips`
* **Required Scope:** `templates:write` or `*`
* **Request Body:**
```json
{
  "ips": "8.243.208.60\n8.243.208.61\n8.243.208.62",
  "cidr": "24",
  "gateway": "8.243.208.1"
}
```
* **Response Example:**
```json
{
  "ok": true,
  "added": 3,
  "message": "Added 3 IP address(es) to template pool."
}
```

#### 5. Force Release Allocated IP
* **Endpoint:** `POST /api/admin/templates/:id/ips/:ipId/release`
* **Required Scope:** `templates:write` or `*`
* **Response Example:**
```json
{
  "ok": true,
  "message": "IP address 8.243.208.52 released back to available pool."
}
```

---

### 6.4 Proxmox VE Nodes & Infrastructure

#### 1. List Proxmox Cluster Nodes
* **Endpoint:** `GET /api/admin/nodes`
* **Required Scope:** `nodes:read` or `*`
* **Response Example:**
```json
{
  "nodes": [
    {
      "id": 2,
      "name": "PVE-03",
      "host": "8.243.208.38",
      "port": 8006,
      "enabled": 1,
      "tls_verify": 0,
      "pve_version": "8.2.4"
    }
  ]
}
```

#### 2. Test Node Connection
* **Endpoint:** `POST /api/admin/nodes/:id/test`
* **Required Scope:** `nodes:read` or `*`
* **Response Example:**
```json
{
  "ok": true,
  "version": {
    "release": "8.2",
    "repoid": "...",
    "version": "8.2.4"
  }
}
```

#### 3. Connect New Proxmox VE Node
* **Endpoint:** `POST /api/admin/nodes`
* **Required Scope:** `nodes:write` or `*`
* **Request Body:**
```json
{
  "name": "pve-backup-node",
  "host": "192.168.1.55",
  "port": 8006,
  "tokenId": "root@pam!panel-token",
  "tokenSecret": "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
  "tlsVerify": false
}
```

---

### 6.5 User Management & Audit Logs

#### 1. List Users
* **Endpoint:** `GET /api/admin/users`
* **Required Scope:** `users:read` or `*`
* **Response Example:**
```json
{
  "users": [
    {
      "id": 2,
      "username": "client_alex",
      "email": "alex@company.com",
      "role": "user",
      "active": 1,
      "server_count": 2,
      "created_at": "2026-11-10 14:20:00"
    }
  ]
}
```

#### 2. Create User Account
* **Endpoint:** `POST /api/admin/users`
* **Required Scope:** `users:write` or `*`
* **Request Body:**
```json
{
  "username": "whmcs_client_582",
  "email": "customer@domain.com",
  "password": "TemporaryRandomPassword456!",
  "role": "user"
}
```
* **Response Example:**
```json
{
  "ok": true,
  "id": 14,
  "message": "User whmcs_client_582 created."
}
```

#### 3. Fetch Audit Logs
* **Endpoint:** `GET /api/admin/logs?limit=50&offset=0`
* **Required Scope:** `logs:read` or `*`
* **Response Example:**
```json
{
  "logs": [
    {
      "id": 182,
      "username": "admin",
      "action": "servers.reboot",
      "detail": "[API: WHMCS Production] Initiated reboot on VPS #12",
      "ip": "203.0.113.15",
      "created_at": "2026-11-17 11:15:20"
    }
  ]
}
```

---

### 6.6 API Keys Management

#### 1. List API Keys
* **Endpoint:** `GET /api/admin/api-keys`
* **Required Scope:** `keys:manage` or `*`
* **Response Example:**
```json
{
  "keys": [
    {
      "id": 5,
      "name": "WHMCS Billing Bot",
      "key_prefix": "atyro_live_6d9f...c0b5",
      "scopes": "*",
      "allowed_ips": "203.0.113.15",
      "rate_limit": 120,
      "active": 1,
      "request_count": 1420,
      "last_used_at": "2026-11-17 11:20:05",
      "created_at": "2026-11-16 10:00:00"
    }
  ]
}
```

#### 2. Generate New API Key
* **Endpoint:** `POST /api/admin/api-keys`
* **Required Scope:** `keys:manage` or `*`
* **Request Body:**
```json
{
  "name": "DevOps Monitoring Script",
  "scopes": "vps:read,nodes:read,logs:read",
  "allowed_ips": "10.0.0.0/24",
  "rate_limit": 60,
  "expires_in_days": 180
}
```
* **Response Example:**
```json
{
  "ok": true,
  "key_id": 6,
  "key_token": "atyro_live_8f192b43d0e518294a7cb019348ecf1249ab50c71a39f61b02845c71932e01a4",
  "key_prefix": "atyro_live_8f19...01a4",
  "name": "DevOps Monitoring Script",
  "message": "API key generated successfully. Save this token now as it cannot be shown again."
}
```

### 6.7 Pterodactyl-Style User & VPS API (Discord Bot & Billing Integration)

The **Application API** follows standard Pterodactyl Panel architectural patterns. External services—including Discord Bots, WHMCS/Blesta modules, and custom dashboards—query users and their assigned VPS instances directly using the user's **email address** or user ID, without requiring any manual setup codes or linking buttons in the web panel.

#### Key Advantages:
* **Zero User Friction**: End-users do not need to click buttons, copy codes, or link accounts inside the panel.
* **Direct Email Resolution**: Query `GET /api/users/email/:email` or `GET /api/application/users?filter[email]=user@example.com`.
* **Complete VPS & Live Status**: The response automatically includes all assigned virtual servers (KVM VMs & LXC Containers) with live power status, IP address, VMID, and suspension status.
* **Full Power & Lifecycle Control**: Bots can issue start, stop, restart, suspend, and unsuspend requests using the API key.

---

#### 1. Direct Email Lookup (Discord Bot & Billing)
* **Endpoint:** `GET /api/users/email/:email`
* **Headers:** `Authorization: Bearer <API_KEY>`
* **Required Scope:** `users:read`, `vps:read`, or `*`
* **Description:** Looks up a user by their registered email address (case-insensitive) and returns their account details along with all assigned VPS instances and their live statuses.

**Request Example (cURL):**
```bash
curl -X GET "http://localhost:3000/api/users/email/client@example.com" \
  -H "Authorization: Bearer atyro_live_xxxxxxxxxxxxxxxxxxxxxxxx"
```

**Response (200 OK):**
```json
{
  "ok": true,
  "found": true,
  "user": {
    "id": 2,
    "uuid": "usr_9b3e10a2-4a11-4f1b-8e2a-115f208168e3",
    "username": "client_alex",
    "email": "client@example.com",
    "role": "user",
    "active": 1,
    "created_at": "2026-11-10 14:20:00"
  },
  "server_count": 2,
  "servers": [
    {
      "id": 14,
      "vmid": 110,
      "name": "u24-deploy-test",
      "node": "PVE-03",
      "node_id": 2,
      "type": "lxc",
      "status": "running",
      "uptime": 86400,
      "cpu_usage": 0.05,
      "mem_usage": 0.32,
      "ip": "192.168.1.150",
      "is_suspended": false,
      "suspended_at": null,
      "suspend_reason": null,
      "expires_at": "2027-01-18T10:00:00.000Z",
      "duration_days": 60,
      "is_expired": 0,
      "days_left": 60,
      "hours_left": 1440,
      "expiry_status": "active",
      "last_renewed_at": "2026-11-18 10:40:00",
      "created_at": "2026-11-16 18:49:52"
    },
    {
      "id": 13,
      "vmid": 109,
      "name": "vps-database",
      "node": "PVE-03",
      "node_id": 2,
      "type": "lxc",
      "status": "suspended",
      "uptime": 0,
      "cpu_usage": null,
      "mem_usage": null,
      "ip": "192.168.1.151",
      "is_suspended": true,
      "suspended_at": "2026-11-17 18:15:42",
      "suspend_reason": "Overdue payment",
      "created_at": "2026-11-16 18:14:22"
    }
  ]
}
```

---

#### 2. Pterodactyl-Compatible Users Filter
* **Endpoint:** `GET /api/application/users?filter[email]=:email`
* **Headers:** `Authorization: Bearer <API_KEY>`
* **Required Scope:** `users:read` or `*`
* **Description:** Compatible with standard Pterodactyl SDKs, bots, and WHMCS plugins.

**Response (200 OK):**
```json
{
  "object": "list",
  "data": [
    {
      "object": "user",
      "attributes": {
        "id": 2,
        "uuid": "usr_9b3e10a2-4a11-4f1b-8e2a-115f208168e3",
        "username": "client_alex",
        "email": "client@example.com",
        "role": "user",
        "root_admin": false,
        "active": true,
        "created_at": "2026-11-10 14:20:00",
        "server_count": 2,
        "servers": [ ... ]
      }
    }
  ],
  "users": [ ... ],
  "meta": {
    "pagination": {
      "total": 1,
      "count": 1,
      "per_page": 1,
      "current_page": 1,
      "total_pages": 1
    }
  },
  "ok": true
}
```

---

#### 3. General User & VPS Lookup Query
* **Endpoint:** `GET /api/users/lookup?email=:email` or `GET /api/users/lookup?username=:username`
* **Headers:** `Authorization: Bearer <API_KEY>`
* **Required Scope:** `users:read` or `*`

---

#### 4. Get Servers for User ID
* **Endpoint:** `GET /api/users/:id/servers`
* **Headers:** `Authorization: Bearer <API_KEY>`
* **Required Scope:** `vps:read`, `users:read`, or `*`

---

#### 5. List All Servers Across Panel
* **Endpoint:** `GET /api/application/servers`
* **Headers:** `Authorization: Bearer <API_KEY>`
* **Required Scope:** `vps:read` or `*`

---

#### 6. Power Action (Pterodactyl-Compatible)
* **Endpoint:** `POST /api/servers/:id/power`
* **Headers:** `Authorization: Bearer <API_KEY>`, `Content-Type: application/json`
* **Required Scope:** `vps:power`, `vps:write`, or `*`
* **Request Body:**
```json
{
  "action": "restart"
}
```
*(Accepted signals: `"start"`, `"stop"`, `"restart"`, `"reboot"`, `"kill"`)*

---

#### 7. 1-Click Suspend & Unsuspend (Billing Panel)
* **Suspend:** `POST /api/servers/:id/suspend` with `{ "reason": "Overdue invoice #1029" }`
* **Unsuspend:** `POST /api/servers/:id/unsuspend`
* **Required Scope:** `vps:power`, `vps:write`, or `*`

#### 8. Renew VPS & Auto-Unsuspend (Billing Invoice Paid)
* **Renew:** `POST /api/servers/:id/renew`
* **Required Scope:** `vps:power`, `vps:write`, or `*`
* **Request:** `{ "days": 30, "auto_unsuspend": true }` or `{ "months": 1 }` or `{ "lifetime": true }`
* **Behavior:** Extends active duration and **automatically unsuspends** the VPS if it was expired or suspended.

---

#### 8. Discord Bot Implementation Example (Discord.js v14)

```javascript
// Discord Bot: Fetch user VPS by Email
const { SlashCommandBuilder, EmbedBuilder } = require('discord.js');
const axios = require('axios');

const PANEL_URL = 'http://YOUR_PANEL_IP:3000';
const API_KEY = 'atyro_live_YOUR_ADMIN_API_KEY';

module.exports = {
  data: new SlashCommandBuilder()
    .setName('vps')
    .setDescription('Manage your Proxmox VPS instances')
    .addSubcommand(sub =>
      sub.setName('list')
        .setDescription('List all your VPS instances by your registered panel email')
        .addStringOption(opt => opt.setName('email').setDescription('Your panel email').setRequired(true))
    ),

  async execute(interaction) {
    const email = interaction.options.getString('email');
    await interaction.deferReply();

    try {
      // Query panel via Pterodactyl-style email endpoint
      const res = await axios.get(`${PANEL_URL}/api/users/email/${encodeURIComponent(email)}`, {
        headers: { 'Authorization': `Bearer ${API_KEY}` }
      });

      const { user, servers } = res.data;

      if (!servers || servers.length === 0) {
        return interaction.editReply(`✅ Account **@${user.username}** found, but no virtual servers are assigned yet.`);
      }

      const embed = new EmbedBuilder()
        .setTitle(`🖥️ VPS Instances for @${user.username}`)
        .setColor(user.role === 'admin' ? 0x6366f1 : 0x22c55e)
        .setDescription(`Registered Email: ``${user.email}`` • Total Servers: **${servers.length}**`);

      servers.forEach(s => {
        const statusEmoji = s.is_suspended ? '⛔ SUSPENDED' : (s.status === 'running' ? '🟢 RUNNING' : '🔴 STOPPED');
        embed.addFields({
          name: `${s.name} (VMID ${s.vmid} • ${s.type.toUpperCase()})`,
          value: `**Status:** ${statusEmoji}\n**Node:** ${s.node}\n**IP:** ``${s.ip || 'DHCP / Auto'}``\n**ID:** ``${s.id}```
        });
      });

      await interaction.editReply({ embeds: [embed] });
    } catch (err) {
      if (err.response?.status === 404) {
        return interaction.editReply(`❌ No user account found with email **${email}**.`);
      }
      return interaction.editReply(`⚠️ API Error: ${err.response?.data?.error || err.message}`);
    }
  }
};
```

---

## 7. Developer Code Examples

### cURL (Bash)

#### 1. List All VPS
```bash
curl -s -X GET "http://localhost:3000/api/dashboard" \
  -H "Authorization: Bearer atyro_live_YOUR_SECRET_TOKEN" \
  -H "Accept: application/json"
```

#### 2. Reboot a Virtual Server
```bash
curl -s -X POST "http://localhost:3000/api/servers/12/action" \
  -H "Authorization: Bearer atyro_live_YOUR_SECRET_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"action": "reboot"}'
```

#### 3. Deploy New VPS from Template (with Optional Custom CPU, RAM & Disk)
```bash
curl -s -X POST "http://localhost:3000/api/admin/templates/1/deploy" \
  -H "Authorization: Bearer atyro_live_YOUR_SECRET_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "userId": 2,
    "name": "api-vps-node",
    "hostname": "vps1.example.com",
    "password": "SuperSecretPassword123!",
    "cores": 4,
    "memory": 4096,
    "disk_size": 50
  }'
```

---

### Python 3 (Requests SDK)

```python
import requests
import json

class AtyroAPI:
    def __init__(self, base_url: str, api_key: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json"
        })

    def list_servers(self):
        """List all virtual servers across the cluster."""
        r = self.session.get(f"{self.base_url}/api/dashboard")
        r.raise_for_status()
        return r.json().get("servers", [])

    def server_action(self, server_id: int, action: str):
        """Execute a power action: start, stop, reboot, shutdown, reset."""
        r = self.session.post(
            f"{self.base_url}/api/servers/{server_id}/action",
            json={"action": action}
        )
        r.raise_for_status()
        return r.json()

    def resize_specs(self, server_id: int, cores: int, memory_mb: int, disk_gb: int = None):
        """Dynamically scale server hardware specifications."""
        payload = {"cores": cores, "memory": memory_mb}
        if disk_gb:
            payload["diskSize"] = disk_gb
        r = self.session.post(
            f"{self.base_url}/api/servers/{server_id}/resize",
            json=payload
        )
        r.raise_for_status()
        return r.json()

    def deploy_from_template(self, template_id: int, user_id: int, name: str, password: str, hostname: str = None, cores: int = None, memory_mb: int = None, disk_gb: int = None):
        """Provision a brand new VPS from template with automatic dedicated IP and optional custom specs."""
        payload = {
            "userId": user_id,
            "name": name,
            "password": password,
            "hostname": hostname or f"{name}.local"
        }
        if cores is not None:
            payload["cores"] = cores
        if memory_mb is not None:
            payload["memory"] = memory_mb
        if disk_gb is not None:
            payload["disk_size"] = disk_gb
        r = self.session.post(
            f"{self.base_url}/api/admin/templates/{template_id}/deploy",
            json=payload
        )
        r.raise_for_status()
        return r.json()

# --- Example Usage ---
if __name__ == "__main__":
    client = AtyroAPI("http://localhost:3000", "atyro_live_YOUR_SECRET_TOKEN")
    
    # 1. Print all servers
    servers = client.list_servers()
    print(f"Total Virtual Servers: {len(servers)}")
    for s in servers:
        print(f"[{s['id']}] VMID {s['vmid']} - {s['name']} | IP: {s['ip_address']} | Status: {s['status']}")
    
    # 2. Reboot server ID 12
    # client.server_action(12, "reboot")
```

---

### Node.js / JavaScript

```javascript
import fetch from "node-fetch";

const API_BASE = "http://localhost:3000/api";
const API_KEY = "atyro_live_YOUR_SECRET_TOKEN";

async function request(endpoint, options = {}) {
  const url = `${API_BASE}${endpoint}`;
  const headers = {
    "Authorization": `Bearer ${API_KEY}`,
    "Content-Type": "application/json",
    ...(options.headers || {})
  };

  const response = await fetch(url, { ...options, headers });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

// 1. Fetch dashboard servers
async function main() {
  try {
    const { servers } = await request("/dashboard");
    console.log("Virtual Servers:", servers);

    // 2. Deploy VPS from template #1
    const deployResult = await request("/admin/templates/1/deploy", {
      method: "POST",
      body: JSON.stringify({
        userId: 1,
        name: "node-worker-01",
        hostname: "worker1.example.com",
        password: "SuperSecretRootPassword2026!"
      })
    });
    console.log("Deployed VPS:", deployResult.server);
  } catch (err) {
    console.error("API Request Failed:", err.message);
  }
}

main();
```

---

### PHP / WHMCS Billing Module

Below is a complete, drop-in integration function for WHMCS server provisioning modules or custom PHP billing applications:

```php
<?php
/**
 * Atyro VPS Panel — WHMCS / PHP Provisioning Integration Class
 */
class AtyroVPSClient {
    private $apiUrl;
    private $apiKey;

    public function __construct($apiUrl, $apiKey) {
        $this->apiUrl = rtrim($apiUrl, '/');
        $this->apiKey = $apiKey;
    }

    private function call($endpoint, $method = 'GET', $data = []) {
        $ch = curl_init();
        $url = $this->apiUrl . '/api' . $endpoint;
        
        $headers = [
            'Authorization: Bearer ' . $this->apiKey,
            'Content-Type: application/json',
            'Accept: application/json'
        ];

        curl_setopt($ch, CURLOPT_URL, $url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
        curl_setopt($ch, CURLOPT_TIMEOUT, 60);

        if ($method === 'POST') {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
        } elseif ($method === 'DELETE') {
            curl_setopt($ch, CURLOPT_CUSTOMREQUEST, 'DELETE');
        }

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);

        if ($err) {
            throw new Exception("cURL Error: " . $err);
        }

        $res = json_decode($response, true);
        if ($httpCode >= 400) {
            throw new Exception(isset($res['error']) ? $res['error'] : "API Error HTTP " . $httpCode);
        }

        return $res;
    }

    /**
     * WHMCS CreateAccount Function
     */
    public function createServer($templateId, $userId, $serverName, $hostname, $rootPassword) {
        return $this->call('/admin/templates/' . intval($templateId) . '/deploy', 'POST', [
            'userId' => intval($userId),
            'name' => $serverName,
            'hostname' => $hostname,
            'password' => $rootPassword
        ]);
    }

    /**
     * WHMCS SuspendAccount Function
     */
    public function suspendServer($serverId) {
        return $this->call('/servers/' . intval($serverId) . '/action', 'POST', [
            'action' => 'stop'
        ]);
    }

    /**
     * WHMCS UnsuspendAccount Function
     */
    public function unsuspendServer($serverId) {
        return $this->call('/servers/' . intval($serverId) . '/action', 'POST', [
            'action' => 'start'
        ]);
    }

    /**
     * WHMCS TerminateAccount Function
     */
    public function terminateServer($serverId) {
        return $this->call('/servers/' . intval($serverId), 'DELETE');
    }

    /**
     * WHMCS Reboot Function
     */
    public function rebootServer($serverId) {
        return $this->call('/servers/' . intval($serverId) . '/action', 'POST', [
            'action' => 'reboot'
        ]);
    }

    /**
     * WHMCS Upgrade / Downgrade Hardware Specs
     */
    public function resizeServer($serverId, $cores, $memoryMb, $diskGb) {
        return $this->call('/servers/' . intval($serverId) . '/resize', 'POST', [
            'cores' => intval($cores),
            'memory' => intval($memoryMb),
            'diskSize' => intval($diskGb)
        ]);
    }
}
```

---

## 8. WebSocket Live Streams

In addition to REST HTTP endpoints, the panel provides a high-performance **Socket.io** WebSocket endpoint for continuous real-time statistics without polling overhead.

### Connection
* **URL:** `ws://<HOST>:3000` (or `wss://`)
* **Transports:** `["websocket", "polling"]`

### Subscribing to Server Telemetry
```javascript
const socket = io("http://localhost:3000");

// Subscribe to a single server's telemetry
socket.emit("subscribe_vps", { id: 12 });

// Receive live 3-second runtime stats
socket.on("vps:stats", (stats) => {
  console.log("Live CPU:", (stats.cpu * 100).toFixed(1) + "%");
  console.log("Live RAM:", stats.mem, "of", stats.maxmem);
});

// Receive live cluster-wide batch metrics
socket.on("vps:batch_stats", (batch) => {
  // Array of { id, vmid, cpu, mem, disk, status }
  console.log("Cluster batch stats received:", batch.length);
});

// Real-time Proxmox node health notifications
socket.on("node_health_alert", (alert) => {
  if (alert.status === "offline") {
    console.warn(`Node ${alert.node_name} is down:`, alert.reason);
  } else if (alert.status === "online") {
    console.log(`Node ${alert.node_name} is restored!`);
  }
});
```

---

## Discord Two-Factor Authentication (2FA) & Account Recovery

The panel features enterprise-grade Discord Two-Factor Authentication (2FA) delivering cryptographically secure 6-digit OTP codes via Discord Bot Direct Messages, combined with HMAC-SHA256 verification, 5-minute expiration, 60-second resend cooldowns, and single-use 12-character backup recovery codes.

### Authentication Endpoints

#### 1. Verify 2FA Login Challenge
`POST /api/auth/2fa/verify`

Completes account sign-in after initial email/password verification by validating the 6-digit Discord OTP or a single-use backup recovery code.

**Request Body:**
```json
{
  "challengeToken": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
  "code": "583921",
  "isBackupCode": false
}
```
*Note: Set `isBackupCode: true` and pass a 12-character code (e.g. `XXXX-XXXX-XXXX`) when signing in with an emergency recovery code. The backup code is permanently burned upon use.*

**Response (200 OK):**
```json
{
  "ok": true,
  "user": {
    "id": 1,
    "uuid": "usr_94e5...",
    "username": "admin",
    "email": "admin@example.com",
    "role": "admin",
    "two_factor_enabled": true
  },
  "csrfToken": "4fa8...",
  "usedBackupCode": false
}
```

---

#### 2. Resend 2FA Discord OTP
`POST /api/auth/2fa/resend`

Generates and delivers a new 6-digit OTP code to the user's Discord DM. Enforces a 60-second cooldown between resend requests.

**Request Body:**
```json
{
  "challengeToken": "3fa85f64-5717-4562-b3fc-2c963f66afa6"
}
```

---

#### 3. Password Reset via Discord 2FA
`POST /api/auth/forgot-password/request`

Initiates self-service password recovery by generating a 5-minute time-limited OTP and sending it to the user's verified Discord DM.

**Request Body:**
```json
{
  "identifier": "username_or_email"
}
```

**Response (200 OK):**
```json
{
  "ok": true,
  "requiresOtp": true,
  "challengeToken": "c8d19a2e-...",
  "maskedDiscord": "••••••••5432",
  "discordUsername": "alex",
  "expiresIn": 300
}
```

#### 4. Confirm Password Reset
`POST /api/auth/forgot-password/verify-reset`

Validates the Discord reset OTP and securely updates the user's password using bcrypt (12 rounds).

**Request Body:**
```json
{
  "challengeToken": "c8d19a2e-...",
  "code": "492018",
  "newPassword": "NewStrongPassword123!"
}
```

---

### 2FA Management Endpoints (User Session Required)

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/api/auth/2fa/setup/start` | `POST` | Dispatches test 6-digit OTP to user's Discord DM to verify DM connectivity |
| `/api/auth/2fa/setup/confirm` | `POST` | Confirms test code, activates 2FA on account, and returns 10 single-use backup recovery codes |
| `/api/auth/2fa/disable` | `POST` | Disables 2FA (requires current password verification: `{ password }`) |
| `/api/auth/2fa/backup-codes/regenerate` | `POST` | Invalidates old codes and generates 10 new backup recovery codes (requires `{ password }`) |
| `/api/auth/discord/connect` | `GET` | Generates Discord OAuth2 account linking URL with signed state |
| `/api/auth/discord/unlink` | `POST` | Disconnects Discord account (only permitted when 2FA is disabled) |
| `/api/admin/security/discord-bot-status` | `GET` | Admin-only endpoint returning live Discord Bot connection & API latency status |
| `/api/admin/users/:id/2fa/reset` | `POST` | Admin emergency reset of 2FA protection for locked-out user accounts |

---

## Summary of Status Codes

| HTTP Code | Description | Meaning |
| :--- | :--- | :--- |
| **200 OK** | Success | Request succeeded and data is returned. |
| **201 Created** | Created | New resource (e.g. VPS or API Key) created successfully. |
| **400 Bad Request** | Validation Error | Missing parameters, invalid CIDR, or wrong format. |
| **401 Unauthorized** | Invalid Token | Missing or incorrect API key. |
| **403 Forbidden** | Access Denied | Insufficient scope, IP not whitelisted, or key expired. |
| **404 Not Found** | Not Found | Requested VM, template, node, or user does not exist. |
| **429 Too Many Requests** | Rate Limited | Sliding window rate limit exceeded; check `Retry-After`. |
| **500 Internal Error** | Server Error | Unhandled server error. |
| **502 Bad Gateway** | Node Offline / Timeout | Proxmox VE node did not respond within threshold. |

---
*Generated for Atyro VPS Control Panel — All rights reserved.*

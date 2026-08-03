# Inline Gateway Setup — Kali Between CyberLab and Metasploitable

This turns Kali from a passive observer into a real inline gateway, so that
`iptables` blocks *actually* stop attack traffic from CyberLab reaching
Metasploitable — matching your proposal's description of the IPS.

These addresses match what your VirtualBox Host Network Manager actually
assigned — no need to swap numbers in your head while configuring VMs.

## Target topology

```
 CyberLab  --[192.168.56.0/24]-->  Kali  --[192.168.118.0/24]-->  Metasploitable
 (attacker)                     (IPS + router)                  (protected server)
```

Kali gets **two** network adapters — one facing each side. Traffic between
CyberLab and Metasploitable has no other path, so it's forced through Kali.

## 1. Host-only networks (already done)

You've already got both of these in Host Network Manager:
- **VirtualBox Host-Only Ethernet Adapter** — `192.168.56.1/24`, DHCP enabled
  → keep CyberLab on this one
- **VirtualBox Host-Only Ethernet Adapter #2** — `192.168.118.1/24`, DHCP
  disabled → put Metasploitable on this one

Leave DHCP disabled on Adapter #2 — Metasploitable gets a static IP, not a
DHCP-assigned one. Adapter 1's DHCP server can stay on, but set CyberLab's
IP statically anyway (below) so it doesn't shift between demo runs.

## 2. Reassign network adapters (all VMs powered off)

**CyberLab** — Settings → Network → Adapter 1 → Host-only Adapter →
**VirtualBox Host-Only Ethernet Adapter** (unchanged)

**Metasploitable** — Settings → Network → Adapter 1 → Host-only Adapter →
**VirtualBox Host-Only Ethernet Adapter #2** (change from the first one)

**Kali** — Settings → Network:
- Adapter 1 → Host-only Adapter → **VirtualBox Host-Only Ethernet Adapter**
- Adapter 2 → **Enable** → Host-only Adapter →
  **VirtualBox Host-Only Ethernet Adapter #2**

## 3. Assign static IPs

**Kali** (edit `/etc/network/interfaces` or use NetworkManager — check actual
interface names first with `ip a`, they may not be exactly `eth0`/`eth1`):
```
NIC 1 (facing CyberLab):       192.168.56.1/24
NIC 2 (facing Metasploitable): 192.168.118.1/24
```

**CyberLab:**
```
IP:      192.168.56.10/24
Gateway: 192.168.56.1        (Kali's NIC 1)
```

**Metasploitable** (edit `/etc/network/interfaces`, then
`sudo /etc/init.d/networking restart`):
```
IP:      192.168.118.10/24
Gateway: 192.168.118.1       (Kali's NIC 2)
```

Update any attack scripts / your DVWA target URL on CyberLab to point at
Metasploitable's new IP: `192.168.118.10`.

## 4. Enable IP forwarding on Kali

```bash
sudo sysctl -w net.ipv4.ip_forward=1
```

To make it persist across reboots:
```bash
echo "net.ipv4.ip_forward=1" | sudo tee -a /etc/sysctl.conf
```

`sentinel_ips.py` now warns you on startup if this is off, since it's the
#1 thing that silently breaks this setup — traffic just won't route at all,
which can look identical to "the IPS isn't seeing anything."

## 5. Run the IPS on the CyberLab-facing interface

You want to catch attacks as they arrive at the perimeter, before they're
forwarded on:

```bash
sudo python3 sentinel_ips.py -i eth0 --web
```

(`eth0` = whichever adapter faces CyberLab, i.e. the one on `192.168.56.1`
— confirm the actual name with `ip a`)

## 6. What changed in the code

`block_ip()` / `_do_unblock()` now add/remove rules on the **`FORWARD`**
chain, not just `INPUT`/`OUTPUT`. This is the actual fix: `INPUT`/`OUTPUT`
only affect traffic addressed to/from Kali itself, which never stopped
CyberLab from reaching Metasploitable directly. `FORWARD` rules apply to
traffic passing *through* Kali as a router — which is what's happening now.
`INPUT`/`OUTPUT` rules are still added too, as a secondary defence in case
an attacker targets Kali directly.

## 7. Quick sanity check before your demo

From CyberLab, before starting the IPS:
```bash
ping 192.168.118.10        # should reach Metasploitable through Kali
traceroute 192.168.118.10  # should show Kali (192.168.56.1) as the hop
```

Then start the IPS on Kali, run an attack from CyberLab (e.g. `sqlmap`
against DVWA at `192.168.118.10`, or `nmap -sS 192.168.118.10`), and confirm:
1. It shows up in the dashboard's alert feed
2. The IP appears under "Currently blocked"
3. `ping 192.168.118.10` from CyberLab now times out — the block is real
4. Clicking **Release** in the dashboard brings the ping back immediately

## Notes

- Add `192.168.56.1` and `192.168.118.1` (Kali's own gateway IPs) to
  `whitelist.txt` so the IPS never accidentally blocks itself.
- If you want CyberLab or Metasploitable to still reach the outside world
  (e.g. for `apt update`), you'd need NAT (`MASQUERADE`) rules on Kali too
  — but for an isolated demo lab, leaving them without internet access is
  simpler and matches your proposal's isolation requirement.

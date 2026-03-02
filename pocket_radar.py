#!/usr/bin/env python3
"""
Pocket Radar Smart Coach (SR1100) — BLE Speed Reader

Reads speed data from a Pocket Radar Smart Coach via Bluetooth Low Energy.
Protocol reverse-engineered from the official Android app (com.pocketradar.android).

The device uses a custom application-layer authentication protocol (NOT standard
BLE SMP pairing). The password is broadcast in the BLE advertisement manufacturer
data, and a 3-step key exchange establishes a session key for AES-128 encryption.

Usage:
    python pocket_radar.py scan               # Find the Pocket Radar
    python pocket_radar.py read               # Authenticate and read speed data
    python pocket_radar.py enumerate          # List GATT services (debug)
    python pocket_radar.py monitor            # Raw notification monitor (debug)

Requirements:
    pip install bleak cryptography
"""

import argparse
import asyncio
import sys
from datetime import datetime

try:
    from bleak import BleakClient, BleakScanner
    from bleak.backends.characteristic import BleakGATTCharacteristic
except ImportError:
    print("Error: bleak is required. Install with: pip install bleak")
    sys.exit(1)

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    print("Error: cryptography is required. Install with: pip install cryptography")
    sys.exit(1)


# ─── BLE Protocol Constants (from decompiled Android app) ────────────────────

# Service and characteristic UUIDs
SERVICE_UUID = "6e0ffff0-19c8-039b-b046-b395e3a2a3b4"
SPEED_CHAR_UUID = "6e0ffff1-19c8-039b-b046-b395e3a2a3b4"   # read, notify
COMMAND_CHAR_UUID = "6e0ffff2-19c8-039b-b046-b395e3a2a3b4"  # write

# Manufacturer company ID in BLE advertisement
MANUFACTURER_ID = 0xCDAB  # 52651

# Message types (byte[2] of 16-byte messages)
MSG_STATUS     = 1   # Status request/response
MSG_SPEED      = 1   # Speed data (same as status, differentiated by context)
MSG_RADAR_CTRL = 3   # Radar on/off
MSG_UNITS      = 7   # Units change
MSG_KEY        = 7   # Key exchange response (from device)
MSG_ACK        = 8   # Acknowledgment
MSG_PUSH       = 9   # Push notification
MSG_WRONG_PWD  = 12  # Wrong password
MSG_ENCRYPT    = 14  # Encryption handshake
MSG_MAC_ADDR   = 28  # MAC address request/response
MSG_PASSWORD   = 37  # Password send (0x25)
MSG_TIMER      = 46  # Timer update
MSG_TUNNEL     = 43  # Tunnel message

# Command byte arrays (16 bytes each)
CMD_STATUS_REQ   = bytes([0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
CMD_RADAR_ON     = bytes([0, 0, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
CMD_RADAR_OFF    = bytes([0, 0, 3, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
CMD_UNITS_MPH    = bytes([0, 0, 7, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
CMD_UNITS_KPH    = bytes([0, 0, 7, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0])
CMD_ENCR_ONE     = bytes([0, 0, 14, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
CMD_ENCR_TWO     = bytes([0, 0, 14, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
CMD_ENCR_THREE   = bytes([0, 0, 14, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
CMD_REQUEST_MAC  = bytes([0, 0, 28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0])
CMD_UPDATE_TIMER = bytes([0, 0, 46, 2, 5, 0, 0, 0, 1, 0, 0, 27, 119, 64, 0, 0])

# Password template: pairPwd bytes go at positions 5-13
CMD_SEND_PWD_TEMPLATE = bytearray([0, 0, 37, 0, 0, 17, 17, 17, 17, 17, 17, 17, 17, 17, 0, 0])

# Timing
HEARTBEAT_INTERVAL = 1.0  # seconds
ACK_TIMEOUT = 3.0         # seconds


# ─── AES-128 ECB Encryption ─────────────────────────────────────────────────

def aes_encrypt(data: bytes, key: bytes) -> bytes:
    """AES-128 ECB encrypt a 16-byte block."""
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    enc = cipher.encryptor()
    return enc.update(data) + enc.finalize()


def aes_decrypt(data: bytes, key: bytes) -> bytes:
    """AES-128 ECB decrypt a 16-byte block."""
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    dec = cipher.decryptor()
    return dec.update(data) + dec.finalize()


# ─── Session Key Derivation (from reverse-engineered libprlib.so) ────────────

# Hardcoded AES key from libprlib.so .rodata (offset 0x630)
_FEISTEL_KEY = bytes.fromhex('808cee9e8a3a5788a2d761138ee79575')
# Verification magic — active chain must equal this after all rounds
_MAGIC = bytes.fromhex('c5b91fca8103b1cf')


def derive_session_key(cipher_24: bytes) -> tuple:
    """
    Derive the 16-byte session key from 24 bytes of cipher data.

    This implements ReturnKey() from libprlib.so — a 3-branch Feistel network
    using AES-128-ECB as the round function with a counter-based tweak.

    The 24-byte cipher is split into three 8-byte chains:
      A (active) = cipher[0:8]   — feeds through all 12 AES rounds
      B (right)  = cipher[8:16]  — alternates with C as the AES block second half
      C (left)   = cipher[16:24] — alternates with B as the AES block second half

    6 iterations (c=5..0), each with 2 AES-128-ECB decrypt passes = 12 total.
    A tweak value (2*c+2 or 2*c+1) is XOR'd into byte 7 of the active chain.
    After all rounds, active must equal _MAGIC (integrity check).
    Session key = state_right[8] + state_left[8].

    Returns (session_key, is_valid).
    """
    active = bytearray(cipher_24[0:8])
    state_right = bytearray(cipher_24[8:16])
    state_left = bytearray(cipher_24[16:24])

    for c in range(5, -1, -1):
        # Pass A: tweak = 2*c + 2
        block = bytearray(16)
        block[0:7] = active[0:7]
        block[7] = active[7] ^ (2 * c + 2)
        block[8:16] = state_left
        D = aes_decrypt(bytes(block), _FEISTEL_KEY)
        active = bytearray(D[0:8])
        state_left = bytearray(D[8:16])

        # Pass B: tweak = 2*c + 1
        block = bytearray(16)
        block[0:7] = active[0:7]
        block[7] = active[7] ^ (2 * c + 1)
        block[8:16] = state_right
        E = aes_decrypt(bytes(block), _FEISTEL_KEY)
        active = bytearray(E[0:8])
        state_right = bytearray(E[8:16])

    session_key = bytes(state_right) + bytes(state_left)
    is_valid = bytes(active) == _MAGIC
    return session_key, is_valid


# ─── Pocket Radar Protocol Handler ──────────────────────────────────────────

class PocketRadarProtocol:
    """Handles the custom authentication and communication protocol."""

    def __init__(self, password: bytes, on_speed=None, verbose=False):
        self.password = password          # 9-byte password from advertisement
        self.on_speed = on_speed          # callback(speed_mph: int)
        self.verbose = verbose

        # Protocol state
        self.pairing_state = 0            # 0-3: key exchange stages
        self.cipher = bytearray(24)       # Collected cipher bytes from device
        self.session_key = bytes(16)      # Derived session key
        self.authenticated = False
        self.auth_event = asyncio.Event()
        self._pending_sends = []          # Commands to send from main loop

        # Device state
        self.idle_state = 255
        self.units = 255                  # 0=MPH, 1=KPH
        self.batt_level = 255
        self.usb_power = 255

        # Communication
        self.client = None
        self._heartbeat_task = None
        self._write_lock = asyncio.Lock()

    def _log(self, msg):
        if self.verbose:
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            print(f"  [{ts}] {msg}")

    async def connect(self, client: BleakClient):
        """Run the authentication protocol after BLE connection is established."""
        self.client = client
        self.pairing_state = 0
        self.authenticated = False
        self.auth_event.clear()

        # Enable notifications on speed characteristic
        self._log("Enabling notifications on speed characteristic...")
        await client.start_notify(SPEED_CHAR_UUID, self._on_notification)

        # Small delay to let the CCCD write complete (mirrors Android's 500ms delay)
        await asyncio.sleep(0.3)

        # Send password (unencrypted, direct write)
        pwd_cmd = bytearray(CMD_SEND_PWD_TEMPLATE)
        for i in range(min(9, len(self.password))):
            pwd_cmd[5 + i] = self.password[i]

        self._log(f"Sending password: {pwd_cmd.hex(' ')}")
        await client.write_gatt_char(COMMAND_CHAR_UUID, bytes(pwd_cmd), response=True)

        # Poll for pending sends while waiting for authentication.
        # The notification callback runs on a CoreBluetooth thread (macOS) and
        # cannot safely use asyncio.create_task(), so it queues sends here.
        self._log("Waiting for key exchange...")
        deadline = asyncio.get_running_loop().time() + 10.0
        while not self.auth_event.is_set():
            # Drain pending sends queued by the notification callback
            while self._pending_sends:
                mode, data = self._pending_sends.pop(0)
                if mode == "raw":
                    await self._send_raw(data)
                elif mode == "auth":
                    await self._send_encrypted_auth(data)
            # Check timeout
            if asyncio.get_running_loop().time() >= deadline:
                print("Authentication timed out. The device may have rejected the password.")
                return False
            await asyncio.sleep(0.05)

        # Drain any final queued sends (e.g. the encrypted encr_three)
        while self._pending_sends:
            mode, data = self._pending_sends.pop(0)
            if mode == "raw":
                await self._send_raw(data)
            elif mode == "auth":
                await self._send_encrypted_auth(data)

        if self.authenticated:
            self._log("Authentication successful!")
            # Start heartbeat
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
            return True
        return False

    def _on_notification(self, sender: BleakGATTCharacteristic, data: bytearray):
        """Handle incoming notifications on the speed characteristic."""
        data = bytearray(data)  # Ensure mutable

        if self.pairing_state < 3:
            self._handle_key_exchange(data)
        else:
            self._handle_authenticated_message(data)

    def _handle_key_exchange(self, data: bytearray):
        """Process key exchange messages during authentication."""
        msg_type = data[2] if len(data) > 2 else 0
        msg_sub = data[3] if len(data) > 3 else 0

        self._log(f"Key exchange: state={self.pairing_state} type={msg_type} sub={msg_sub} data={data.hex(' ')}")

        if msg_type == MSG_WRONG_PWD:
            print("ERROR: Device rejected the password!")
            self.auth_event.set()
            return

        if msg_type != MSG_KEY:
            self._log(f"Unexpected message type {msg_type} during key exchange")
            return

        if self.pairing_state == 0 and msg_sub == 0:
            # Collect first 8 cipher bytes
            self.cipher[0:8] = data[6:14]
            self._log(f"Cipher[0:8] = {self.cipher[0:8].hex(' ')}")
            self.pairing_state = 1
            # Queue encr_one to be sent from the main event loop
            self._pending_sends.append(("raw", CMD_ENCR_ONE))

        elif self.pairing_state == 1 and msg_sub == 1:
            # Collect next 8 cipher bytes
            self.cipher[8:16] = data[6:14]
            self._log(f"Cipher[8:16] = {self.cipher[8:16].hex(' ')}")
            self.pairing_state = 2
            # Queue encr_two to be sent from the main event loop
            self._pending_sends.append(("raw", CMD_ENCR_TWO))

        elif self.pairing_state == 2 and msg_sub == 2:
            # Collect last 8 cipher bytes
            self.cipher[16:24] = data[6:14]
            self._log(f"Full cipher: {self.cipher.hex(' ')}")

            # Derive session key using Feistel network from libprlib.so
            self.session_key, is_valid = derive_session_key(bytes(self.cipher))
            self._log(f"Session key: {self.session_key.hex(' ')} (valid={is_valid})")

            if not is_valid:
                print("WARNING: Key derivation magic check failed!")

            self.pairing_state = 3
            self.authenticated = True
            # Queue encr_three ENCRYPTED with session key
            self._pending_sends.append(("auth", CMD_ENCR_THREE))
            self.auth_event.set()

    def _handle_authenticated_message(self, data: bytearray):
        """Process encrypted messages after authentication."""
        # Decrypt
        try:
            decrypted = bytearray(aes_decrypt(bytes(data), self.session_key))
        except Exception as e:
            self._log(f"Decrypt error: {e}, raw={data.hex(' ')}")
            return

        msg_type = decrypted[2]
        msg_sub = decrypted[3]

        if msg_type == 1 and msg_sub == 0:
            # Speed data: byte[13] = speed value (unsigned)
            speed = decrypted[13] & 0xFF
            if speed > 0:
                self._log(f"Speed: {speed} (raw: {decrypted.hex(' ')})")
                if self.on_speed:
                    self.on_speed(speed)

        elif msg_type == 3 and msg_sub == 0:
            # Status response
            idle = decrypted[13]
            units = decrypted[12]
            usb = decrypted[11]
            batt = decrypted[10]
            if idle != self.idle_state:
                self.idle_state = idle
                state_name = {1: "MEASURING", 2: "IDLE"}.get(idle, f"UNKNOWN({idle})")
                self._log(f"State: {state_name}")
            if units != self.units:
                self.units = units
                unit_name = {0: "MPH", 1: "KPH"}.get(units, f"?({units})")
                self._log(f"Units: {unit_name}")
            if batt != self.batt_level:
                self.batt_level = batt
                self._log(f"Battery: {batt}")

        elif msg_type == 8:
            # ACK
            self._log(f"ACK: sub={msg_sub} data={decrypted.hex(' ')}")

        elif msg_type == 9:
            # Push notification
            push_type = decrypted[13]
            if push_type == 1:
                self.idle_state = 1
                self._log("Push: MEASURING")
            elif push_type == 2:
                self.idle_state = 2
                self._log("Push: IDLE")
            elif push_type == 3:
                self.units = 0
                self._log("Push: MPH")
            elif push_type == 4:
                self.units = 1
                self._log("Push: KPH")

        elif msg_type == 28:
            # MAC address
            mac = ":".join(f"{decrypted[i] & 0xFF:02X}" for i in range(8, 14))
            self._log(f"Device MAC: {mac}")

        else:
            self._log(f"Message: type={msg_type} sub={msg_sub} data={decrypted.hex(' ')}")

    async def _send_raw(self, data: bytes):
        """Write 16 bytes to command characteristic without encryption."""
        async with self._write_lock:
            self._log(f"TX (raw): {data.hex(' ')}")
            await self.client.write_gatt_char(COMMAND_CHAR_UUID, data, response=True)

    async def _send_encrypted(self, data: bytes):
        """Encrypt and write 16 bytes to command characteristic."""
        encrypted = aes_encrypt(data, self.session_key)
        async with self._write_lock:
            self._log(f"TX (enc): {data.hex(' ')}")
            await self.client.write_gatt_char(COMMAND_CHAR_UUID, encrypted, response=True)

    async def _send_encrypted_auth(self, data: bytes):
        """Send encrypted authentication completion (encr_three)."""
        encrypted = aes_encrypt(data, self.session_key)
        async with self._write_lock:
            self._log(f"TX (auth): {encrypted.hex(' ')}")
            await self.client.write_gatt_char(COMMAND_CHAR_UUID, encrypted, response=True)

    async def _heartbeat_loop(self):
        """Send periodic status requests to keep the connection alive."""
        try:
            while self.authenticated and self.client and self.client.is_connected:
                await asyncio.sleep(HEARTBEAT_INTERVAL)
                try:
                    await self._send_encrypted(CMD_STATUS_REQ)
                except Exception as e:
                    self._log(f"Heartbeat error: {e}")
                    break
        except asyncio.CancelledError:
            pass

    async def stop(self):
        """Clean up."""
        self.authenticated = False
        if self._heartbeat_task:
            self._heartbeat_task.cancel()
            try:
                await self._heartbeat_task
            except asyncio.CancelledError:
                pass


# ─── Device Discovery ────────────────────────────────────────────────────────

async def find_pocket_radar(duration=8.0, verbose=False):
    """
    Scan for Pocket Radar Smart Coach devices.
    Returns (address, name, password) or (None, None, None).
    """
    if verbose:
        print(f"Scanning for Pocket Radar ({duration}s)...")

    devices = await BleakScanner.discover(timeout=duration, return_adv=True)

    for addr, (device, adv) in devices.items():
        name = adv.local_name or device.name or ""

        # Check for SC-XXX name pattern
        if not name.upper().startswith("SC-"):
            continue

        # Check for manufacturer data with our company ID
        if MANUFACTURER_ID not in adv.manufacturer_data:
            if verbose:
                print(f"  Found {name} ({addr}) but no manufacturer data")
            continue

        mfr_data = adv.manufacturer_data[MANUFACTURER_ID]
        if len(mfr_data) < 10:
            if verbose:
                print(f"  Found {name} ({addr}) but manufacturer data too short ({len(mfr_data)} bytes)")
            continue

        pairing_status = mfr_data[0]
        password = bytes(mfr_data[1:10])

        if verbose:
            status_str = "available" if pairing_status == 1 else f"paired(status={pairing_status})"
            print(f"  Found: {name} ({addr}) [{status_str}]")
            print(f"    Manufacturer data: {mfr_data.hex(' ')}")
            print(f"    Password (hex): {password.hex(' ')}")
            print(f"    RSSI: {adv.rssi} dBm")

        return addr, name, password

    # Also check for devices by service UUID
    for addr, (device, adv) in devices.items():
        name = adv.local_name or device.name or ""
        if adv.service_uuids and SERVICE_UUID.lower() in [u.lower() for u in adv.service_uuids]:
            if verbose:
                print(f"  Found by service UUID: {name} ({addr})")
                print(f"  WARNING: No manufacturer data found, cannot extract password.")
            if MANUFACTURER_ID in adv.manufacturer_data:
                mfr_data = adv.manufacturer_data[MANUFACTURER_ID]
                password = bytes(mfr_data[1:10]) if len(mfr_data) >= 10 else None
                return addr, name, password

    if verbose:
        print("  No Pocket Radar found. Make sure it's powered on and in range.")
    return None, None, None


# ─── Commands ────────────────────────────────────────────────────────────────

async def cmd_scan(args):
    """Scan for BLE devices and identify Pocket Radar units."""
    duration = getattr(args, "duration", 10.0)
    print(f"Scanning for BLE devices ({duration}s)...\n")

    devices = await BleakScanner.discover(timeout=duration, return_adv=True)

    if not devices:
        print("No BLE devices found.")
        return

    candidates = []
    for addr, (device, adv) in devices.items():
        name = adv.local_name or device.name or ""
        is_pr = name.upper().startswith("SC-") or (
            adv.service_uuids and SERVICE_UUID.lower() in [u.lower() for u in adv.service_uuids]
        )

        entry = {
            "address": addr,
            "name": name or "(unknown)",
            "rssi": adv.rssi,
            "mfr_data": adv.manufacturer_data,
            "service_uuids": adv.service_uuids,
            "is_pr": is_pr,
        }
        candidates.append(entry)

    # Sort by RSSI (strongest first)
    candidates.sort(key=lambda d: d["rssi"], reverse=True)

    pr_devices = [d for d in candidates if d["is_pr"]]
    if pr_devices:
        print("=== POCKET RADAR DEVICES ===\n")
        for d in pr_devices:
            print(f"  {d['name']:20s}  {d['address']}  {d['rssi']:>4d} dBm")
            if MANUFACTURER_ID in d["mfr_data"]:
                mfr = d["mfr_data"][MANUFACTURER_ID]
                status = "available" if mfr[0] == 1 else f"paired({mfr[0]})"
                pwd = mfr[1:10].hex(' ') if len(mfr) >= 10 else "?"
                print(f"    Status: {status}")
                print(f"    Password: {pwd}")
            if d["service_uuids"]:
                for uuid in d["service_uuids"]:
                    print(f"    Service: {uuid}")
        print()

    print(f"=== ALL DEVICES ({len(candidates)}) ===\n")
    for d in candidates:
        marker = " <<<" if d["is_pr"] else ""
        print(f"  {d['rssi']:>4d} dBm  {d['address']}  {d['name']}{marker}")

    if pr_devices:
        addr = pr_devices[0]["address"]
        print(f"\nNext: python pocket_radar.py read --address {addr}")


async def cmd_enumerate(args):
    """List all GATT services and characteristics."""
    address = args.address
    if not address:
        address, _, _ = await find_pocket_radar()
        if not address:
            return

    print(f"Connecting to {address}...")
    async with BleakClient(address, timeout=15.0) as client:
        print(f"Connected: {client.is_connected}\n")

        for service in client.services:
            print(f"Service: {service.uuid}")
            if service.description:
                print(f"  Desc: {service.description}")
            for char in service.characteristics:
                props = ", ".join(char.properties)
                print(f"  Char: {char.uuid}  [{props}]")
                if "read" in char.properties:
                    try:
                        val = await client.read_gatt_char(char.uuid)
                        try:
                            text = val.decode("utf-8").strip()
                            print(f"    Value: {val.hex(' ')}  ({text!r})")
                        except (UnicodeDecodeError, ValueError):
                            print(f"    Value: {val.hex(' ')}")
                    except Exception as e:
                        print(f"    Value: (error: {e})")
                for desc in char.descriptors:
                    print(f"    Desc: {desc.uuid}")
            print()


async def cmd_monitor(args):
    """Subscribe to all notifications and print raw data."""
    address = args.address
    if not address:
        address, _, _ = await find_pocket_radar()
        if not address:
            return

    print(f"Connecting to {address}...")
    async with BleakClient(address, timeout=15.0) as client:
        print(f"Connected. Subscribing to notifications...\n")

        for service in client.services:
            for char in service.characteristics:
                if "notify" in char.properties or "indicate" in char.properties:
                    uuid = char.uuid
                    def make_cb(u):
                        def cb(sender, data):
                            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
                            print(f"  [{ts}] {u[-8:]}  {data.hex(' ')}")
                        return cb
                    try:
                        await client.start_notify(uuid, make_cb(uuid))
                        print(f"  Subscribed: {uuid}")
                    except Exception as e:
                        print(f"  Failed: {uuid} - {e}")

        print(f"\nMonitoring... Ctrl+C to stop.\n" + "-" * 60)
        try:
            while client.is_connected:
                await asyncio.sleep(0.1)
        except KeyboardInterrupt:
            pass
        print("\nStopped.")


async def cmd_read(args):
    """Authenticate with the Pocket Radar and read speed data."""
    address = args.address
    password = None

    if not address:
        address, name, password = await find_pocket_radar(verbose=args.verbose)
        if not address:
            return
    else:
        # If address given, we still need to scan for password
        if args.verbose:
            print(f"Scanning for password from device advertisement...")
        devices = await BleakScanner.discover(timeout=5, return_adv=True)
        for addr, (device, adv) in devices.items():
            if addr.upper() == address.upper() or (
                device.address and device.address.upper() == address.upper()
            ):
                if MANUFACTURER_ID in adv.manufacturer_data:
                    mfr = adv.manufacturer_data[MANUFACTURER_ID]
                    if len(mfr) >= 10:
                        password = bytes(mfr[1:10])
                        if args.verbose:
                            print(f"  Password extracted: {password.hex(' ')}")
                break

    if not password:
        print("Could not extract password from BLE advertisement.", file=sys.stderr)
        print("Make sure the Pocket Radar is powered on and nearby.", file=sys.stderr)
        return

    verbose = args.verbose

    def on_speed(speed):
        now = datetime.now()
        timestamp = now.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        print(f"{timestamp}\t{speed}")

    protocol = PocketRadarProtocol(
        password=password,
        on_speed=on_speed,
        verbose=verbose,
    )

    if verbose:
        print(f"Connecting to {address}...")

    try:
        async with BleakClient(address, timeout=15.0) as client:
            if verbose:
                print(f"Connected: {client.is_connected}")

            success = await protocol.connect(client)
            if not success:
                print("Authentication failed.", file=sys.stderr)
                if not verbose:
                    print("Run with -v for details.", file=sys.stderr)
                return

            if verbose:
                print(f"Authenticated. Waiting for speed readings... (Ctrl+C to stop)")

            try:
                while client.is_connected:
                    await asyncio.sleep(0.1)
            except KeyboardInterrupt:
                pass

            await protocol.stop()

    except Exception as e:
        print(f"Connection error: {e}", file=sys.stderr)


# ─── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Pocket Radar Smart Coach BLE Speed Reader",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Protocol:
  The Smart Coach uses a custom BLE authentication protocol. The 9-byte
  password is broadcast in the BLE advertisement manufacturer data
  (company ID 0xCDAB). After connecting, a 3-step key exchange establishes
  an AES-128 session key for encrypting all subsequent communication.

Examples:
  %(prog)s scan                          Find the Pocket Radar
  %(prog)s read                          Connect and read speed data
  %(prog)s read -v                       Verbose protocol debugging
  %(prog)s enumerate                     List GATT services
""",
    )

    parser.add_argument("--address", "-a", help="BLE device address")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")

    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Scan for Pocket Radar devices")
    scan_p.add_argument("--duration", "-d", type=float, default=10.0)

    sub.add_parser("enumerate", help="List GATT services")
    sub.add_parser("monitor", help="Raw notification monitor")

    sub.add_parser("read", help="Read speed data")

    args = parser.parse_args()
    if not args.command:
        args.command = "scan"

    commands = {
        "scan": cmd_scan,
        "enumerate": cmd_enumerate,
        "monitor": cmd_monitor,
        "read": cmd_read,
    }

    try:
        asyncio.run(commands[args.command](args))
    except KeyboardInterrupt:
        print("\nInterrupted.")


if __name__ == "__main__":
    main()

import time
import os
import json
import random
import paho.mqtt.client as mqtt
import ascon
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BROKER_IP = "127.0.0.1"
BROKER_PORT = 1883
TOPIC = "iiot/telemetry/secure"

# Shared 128-bit (16-byte) Pre-Shared Key (PSK)
PSK = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
MODES = ["RAW", "ASCON128", "AES128GCM"]

client = mqtt.Client(client_id="Virtual_ESP32_Crypto_Node")
client.connect(BROKER_IP, BROKER_PORT, 60)
client.loop_start()

aesgcm = AESGCM(PSK)
seq = 0

print(f"[Virtual ESP32] Publishing secured telemetry to '{TOPIC}'...")

try:
    while True:
        seq += 1
        # Cycle through modes every 5 packets so you can compare live on the dashboard
        mode = MODES[(seq // 5) % len(MODES)]

        temp = round(27.5 + random.uniform(-0.4, 0.8), 2)
        vib_spike = random.uniform(0.0, 0.45) if random.random() > 0.7 else random.uniform(0.0, 0.05)
        vib = round(1.0 + vib_spike, 3)
        tx_ts = int(time.time() * 1000)

        inner_payload = json.dumps({"temp": temp, "vib": vib, "tx_ts": tx_ts}).encode("utf-8")
        # Associated Data (AD): binds sequence number and mode to the authentication tag
        ad = f"{seq}:{mode}".encode("utf-8")

        t_start = time.perf_counter_ns()

        if mode == "RAW":
            nonce_hex = ""
            ct_hex = inner_payload.hex()
            tag_hex = ""
        elif mode == "ASCON128":
            nonce = os.urandom(16)
            # ascon.encrypt returns ciphertext + 16-byte tag concatenated
            ct_and_tag = ascon.encrypt(PSK, nonce, ad, inner_payload, variant="Ascon-128")
            nonce_hex = nonce.hex()
            ct_hex = ct_and_tag[:-16].hex()
            tag_hex = ct_and_tag[-16:].hex()
        elif mode == "AES128GCM":
            nonce = os.urandom(12)
            # AESGCM.encrypt returns ciphertext + 16-byte tag concatenated
            ct_and_tag = aesgcm.encrypt(nonce, inner_payload, ad)
            nonce_hex = nonce.hex()
            ct_hex = ct_and_tag[:-16].hex()
            tag_hex = ct_and_tag[-16:].hex()

        enc_us = round((time.perf_counter_ns() - t_start) / 1000.0, 2)

        envelope = {
            "mode": mode,
            "seq": seq,
            "nonce": nonce_hex,
            "ct": ct_hex,
            "tag": tag_hex,
            "enc_us": enc_us
        }

        wire_bytes = json.dumps(envelope)
        client.publish(TOPIC, wire_bytes)
        print(f"[TX #{seq} | {mode:9s}] Enc: {enc_us:6.2f} us | Wire: {len(wire_bytes)} B")
        time.sleep(1.0)

except KeyboardInterrupt:
    print("\n[Virtual ESP32] Stopped.")
    client.loop_stop()
    client.disconnect()
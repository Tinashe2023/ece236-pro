const mqtt = require("mqtt");
const crypto = require("crypto");
const fs = require("fs");
const { WebSocketServer } = require("ws");
const ascon = require("js-ascon");

const BROKER_URL = "mqtt://localhost:1883";
const TELEMETRY_TOPIC = "iiot/telemetry/secure";
const WS_PORT = 8080;

// Must match the 16-byte PSK on the edge node
const PSK = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");

let highestSeqSeen = 0;
let lastValidRxTime = Date.now();

// Initialize CSV dataset logger for Phase 3 analysis
const CSV_FILE = "benchmark_log.csv";
if (!fs.existsSync(CSV_FILE)) {
  fs.writeFileSync(
    CSV_FILE,
    "timestamp,mode,seq,wire_bytes,enc_us,dec_us,one_way_delay_ms,aoi_ms,status\n",
  );
}

function decryptEnvelope(env) {
  const tStart = process.hrtime.bigint();
  const mode = env.mode;
  const seq = Number(env.seq);
  const ad = Buffer.from(`${seq}:${mode}`, "utf-8");

  // 1. Replay Attack Check (Monotonic Sequence Guard)
  if (seq <= highestSeqSeen && seq !== 1) {
    return {
      valid: false,
      reason: `REPLAY_DETECTED (seq ${seq} <= ${highestSeqSeen})`,
      decUs: 0,
    };
  }

  try {
    let plaintextBuf;

    if (mode === "RAW") {
      plaintextBuf = Buffer.from(env.ct, "hex");
    } else if (mode === "ASCON128") {
      const nonce = Buffer.from(env.nonce, "hex");
      const ct = Buffer.from(env.ct, "hex");
      const tag = Buffer.from(env.tag, "hex");
      const combined = Buffer.concat([ct, tag]);
      const decrypted = ascon.decrypt(PSK, nonce, ad, combined);
      if (!decrypted) throw new Error("ASCON Tag Verification Failed");
      plaintextBuf = Buffer.from(decrypted);
    } else if (mode === "AES128GCM") {
      const nonce = Buffer.from(env.nonce, "hex");
      const ct = Buffer.from(env.ct, "hex");
      const tag = Buffer.from(env.tag, "hex");
      const decipher = crypto.createDecipheriv("aes-128-gcm", PSK, nonce);
      decipher.setAAD(ad);
      decipher.setAuthTag(tag);
      plaintextBuf = Buffer.concat([decipher.update(ct), decipher.final()]);
    } else {
      return { valid: false, reason: "UNKNOWN_CIPHER_MODE", decUs: 0 };
    }

    const decUs = Number(process.hrtime.bigint() - tStart) / 1000.0;
    const sensorData = JSON.parse(plaintextBuf.toString("utf-8"));
    highestSeqSeen = seq;

    return { valid: true, sensorData, decUs };
  } catch (err) {
    const decUs = Number(process.hrtime.bigint() - tStart) / 1000.0;
    return { valid: false, reason: `TAMPER_DETECTED (${err.message})`, decUs };
  }
}

const mqttClient = mqtt.connect(BROKER_URL);
const wss = new WebSocketServer({ port: WS_PORT });

mqttClient.on("connect", () => {
  console.log("[MQTT] Connected to Mosquitto Broker.");
  mqttClient.subscribe(TELEMETRY_TOPIC);
});

mqttClient.on("message", (topic, message) => {
  const arrivalTime = Date.now();
  const wireBytes = message.length;

  let env;
  try {
    env = JSON.parse(message.toString());
  } catch (e) {
    console.error("[Security Alert] Non-JSON garbage dropped.");
    return;
  }

  const result = decryptEnvelope(env);

  if (!result.valid) {
    console.warn(
      `[SECURITY ALERT] Packet #${env.seq} BLOCKED: ${result.reason}`,
    );
    fs.appendFileSync(
      CSV_FILE,
      `${arrivalTime},${env.mode},${env.seq},${wireBytes},${env.enc_us || 0},${result.decUs.toFixed(2)},0,0,BLOCKED_${result.reason}\n`,
    );

    // Notify dashboard of blocked attack
    const alertMsg = JSON.stringify({
      alert: true,
      seq: env.seq,
      mode: env.mode,
      reason: result.reason,
      server_rx_ts: arrivalTime,
    });
    wss.clients.forEach((c) => {
      if (c.readyState === 1) c.send(alertMsg);
    });
    return;
  }

  const { temp, vib, tx_ts } = result.sensorData;
  const oneWayDelay = Math.max(0, arrivalTime - Number(tx_ts));
  // Age of Information (AoI): time elapsed since previous valid update + current network delay
  const interArrival = arrivalTime - lastValidRxTime;
  const peakAoiMs = interArrival + oneWayDelay;
  lastValidRxTime = arrivalTime;

  fs.appendFileSync(
    CSV_FILE,
    `${arrivalTime},${env.mode},${env.seq},${wireBytes},${env.enc_us},${result.decUs.toFixed(2)},${oneWayDelay},${peakAoiMs},OK\n`,
  );

  const twinPayload = {
    alert: false,
    mode: env.mode,
    seq: env.seq,
    temp,
    vib,
    enc_us: env.enc_us,
    dec_us: Number(result.decUs.toFixed(2)),
    wire_bytes: wireBytes,
    one_way_delay_ms: oneWayDelay,
    aoi_ms: peakAoiMs,
    server_rx_ts: arrivalTime,
  };

  console.log(
    `[OK | ${env.mode}] #${env.seq} | Temp: ${temp}°C | Enc: ${env.enc_us}µs | AoI: ${peakAoiMs}ms`,
  );
  wss.clients.forEach((c) => {
    if (c.readyState === 1) c.send(JSON.stringify(twinPayload));
  });
});

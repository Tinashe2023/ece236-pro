#include <Arduino.h>
#include <WiFi.h>
#include <PubSubClient.h>
#include <ArduinoJson.h>
#include <DHT.h>
#include <Wire.h>
#include <Adafruit_Sensor.h>
#include <Adafruit_ADXL345_U.h>
#include <time.h>

// --- PIN DEFINITIONS ---
#define DHTPIN       4        // Digital Pin D4
#define DHTTYPE      DHT22

// --- CONFIGURATION ---
const char* WIFI_SSID   = "LPU Library";
const char* WIFI_PASS   = "123456789a";
const char* MQTT_SERVER = "172.26.87.57"; // Laptop IP
const int   MQTT_PORT   = 1883;
const char* MQTT_TOPIC  = "iiot/telemetry/raw";

DHT dht(DHTPIN, DHTTYPE);
Adafruit_ADXL345_Unified accel = Adafruit_ADXL345_Unified(12345);
WiFiClient espClient;
PubSubClient client(espClient);

bool accelStatus = false;
uint32_t sequenceNum = 0;
unsigned long lastPublish = 0;
const long publishInterval = 1000;

void setupWiFi() {
  Serial.printf("\n[Wi-Fi] Connecting to: %s\n", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_SSID, WIFI_PASS);

  int timeout = 0;
  while (WiFi.status() != WL_CONNECTED && timeout < 40) {
    delay(500);
    Serial.print(".");
    timeout++;
  }

  if (WiFi.status() == WL_CONNECTED) {
    Serial.printf("\n[Wi-Fi] Connected! IP: %s\n", WiFi.localIP().toString().c_str());
  } else {
    Serial.println("\n[Wi-Fi Error] Connection timed out.");
    return;
  }

  configTime(0, 0, "pool.ntp.org", "time.nist.gov");
  Serial.println("[NTP] Syncing clock...");

  time_t now = time(nullptr);
  int attempts = 0;
  while (now < 1700000000L && attempts < 10) {
    delay(500);
    now = time(nullptr);
    attempts++;
  }

  if (now >= 1700000000L) {
    Serial.printf("[NTP] Synced: %s", ctime(&now));
  }
}

uint64_t getUnixMs() {
  return (uint64_t)time(nullptr) * 1000ULL + (millis() % 1000);
}

void reconnectMQTT() {
  while (!client.connected()) {
    Serial.print("Attempting MQTT connection...");
    if (client.connect("ESP32_Telemetry_Node")) {
      Serial.println("Connected to Broker!");
    } else {
      Serial.printf("Failed, rc=%d. Retrying in 2 seconds...\n", client.state());
      delay(2000);
    }
  }
}

void setup() {
  Serial.begin(115200);
  
  // Initialize DHT22
  dht.begin();

  // Initialize I2C Bus on GPIO21 (SDA) and GPIO22 (SCL)
  Wire.begin(21, 22);

  // Initialize ADXL345 Accelerometer with address checks
  if (accel.begin(0x53)) {
    accelStatus = true;
    accel.setRange(ADXL345_RANGE_16_G);
    Serial.println("[OK] ADXL345 initialized at 0x53.");
  } else if (accel.begin(0x1D)) {
    accelStatus = true;
    accel.setRange(ADXL345_RANGE_16_G);
    Serial.println("[OK] ADXL345 initialized at 0x1D.");
  } else {
    accelStatus = false;
    Serial.println("[ERROR] ADXL345 not detected! Ensure CS -> 3V3 and SDO -> GND.");
  }

  setupWiFi();
  client.setServer(MQTT_SERVER, MQTT_PORT);
}

void loop() {
  if (!client.connected()) {
    reconnectMQTT();
  }
  client.loop();

  unsigned long now = millis();
  if (now - lastPublish >= publishInterval) {
    lastPublish = now;

    // 1. Read DHT22
    float temperature = dht.readTemperature();
    if (isnan(temperature)) {
      temperature = 0.0; // Indicates DHT read error
    }

    // 2. Read ADXL345 (Only if sensor was detected)
    float vibrationG = 0.0;
    if (accelStatus) {
      sensors_event_t event;
      accel.getEvent(&event);
      float rawMag = sqrt(pow(event.acceleration.x, 2) + 
                          pow(event.acceleration.y, 2) + 
                          pow(event.acceleration.z, 2));
      vibrationG = rawMag / 9.80665;
    }

    // 3. Publish Payload
    JsonDocument doc;
    doc["seq"]   = ++sequenceNum;
    doc["temp"]  = temperature;
    doc["vib"]   = vibrationG;
    doc["tx_ts"] = getUnixMs();

    char buffer[256];
    size_t bytesWritten = serializeJson(doc, buffer);

    bool success = client.publish(MQTT_TOPIC, buffer);
    if (success) {
      Serial.printf("[TX #%u] Temp: %.2f C | Vib: %.3f G | Sent (%u bytes)\n", 
                    sequenceNum, temperature, vibrationG, bytesWritten);
    } else {
      Serial.println("[TX Error] Failed to publish message.");
    }
  }
}
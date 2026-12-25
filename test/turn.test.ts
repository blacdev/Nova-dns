import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { createSocket } from "node:dgram";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { checkRelay, decode, encode, errorOf, readAddress } from "../src/turn/check.js";
import { tally } from "../src/turn/shipper.js";

// Lines exactly as coturn 4.6 wrote them in a real run (see deploy/turn).
const LOG = [
  "2026-10-31T18:54:22+0000: session 000000000000000001: usage: realm=<turn.example.test>, username=<1793494455:11111111-2222-3333-4444-555555555555>, rp=31, rb=3788, sp=31, sb=3012",
  "2026-10-31T18:54:22+0000: session 000000000000000001: peer usage: realm=<turn.example.test>, username=<1793494455:11111111-2222-3333-4444-555555555555>, rp=20, rb=2000, sp=20, sb=2000",
  "2026-10-31T18:54:22+0000: session 000000000000000001: closed (2nd stage), user <1793494455:11111111-2222-3333-4444-555555555555> realm <turn.example.test> origin <>, local 192.0.2.2:3478, remote 192.0.2.2:57439, reason: allocation timeout",
  "2026-10-31T18:54:22+0000: session 000000000000000001: peer 192.0.2.2:3481 deleted",
];

describe("TURN usage from coturn's log", () => {
  it("adds bytes and sessions per studio and day, ignoring peer-side lines", () => {
    expect(tally(LOG)).toEqual([{ studio_id: "11111111-2222-3333-4444-555555555555", day: "2026-10-31", bytes: 6800, sessions: 1 }]);
  });
});

/** turnserver.conf as render-config.sh writes it: its settings, without comments. */
function rendered(env: Record<string, string>): string[] {
  const dir = mkdtempSync(join(tmpdir(), "nova-turn-"));
  try {
    execFileSync("sh", ["deploy/turn/render-config.sh", join(dir, "turnserver.conf")],
      { env: { PATH: process.env.PATH, TURN_SHARED_SECRET: "s", TURN_HOST: "turn.example.test", ...env }, stdio: "pipe" });
    return readFileSync(join(dir, "turnserver.conf"), "utf8").split("\n").filter((l) => l && !l.startsWith("#"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("the relay's configuration", () => {
  it("behind a router no station's address is allowed, whatever an older setup left behind", () => {
    const conf = rendered({ TURN_EXTERNAL_IP: "203.0.113.7/10.10.0.182", TURN_ALLOWED_PEER_IP: "10.10.0.137" });
    expect(conf.some((l) => l.startsWith("allowed-peer-ip"))).toBe(false);
    expect(conf).toContain("denied-peer-ip=10.0.0.0-10.255.255.255");
    expect(conf).toContain("no-tcp-relay"); // coturn allows its own address: without this, its machine's TCP services too
    expect(conf).toContain("external-ip=203.0.113.7/10.10.0.182");
  });

  it("TLS is on the platform's default port unless told otherwise", () => {
    expect(rendered({})).toContain("tls-listening-port=5349");
    expect(rendered({ TURN_TLS_PORT: "7443" })).toContain("tls-listening-port=7443");
  });
});

describe("the relay's check", () => {
  it("reads and signs STUN messages", () => {
    const id = Buffer.from("0102030405060708090a0b0c", "hex");
    const key = Buffer.from("key");
    const b = encode(0x0003, id, [[0x0006, Buffer.from("abc")]], key);
    expect(b.readUInt16BE(2)).toBe(b.length - 20);
    expect(b.subarray(-20)).toEqual(createHmac("sha1", key).update(b.subarray(0, -24)).digest());
    expect(decode(b)).toMatchObject({ type: 3, id: id.toString("hex") });
    expect(decode(b)!.attrs.get(0x0006)!.toString()).toBe("abc");
    expect(decode(Buffer.from("HTTP/1.1 400 Bad Request"))).toBeNull();
    // RFC 5769, 2.2: 192.0.2.1 port 32853.
    expect(readAddress(Buffer.from("0001a147e112a643", "hex"))).toBe("192.0.2.1:32853");
    expect(errorOf(decode(encode(0x0118, id, [[0x0009, Buffer.concat([Buffer.from([0, 0, 4, 3]), Buffer.from("Forbidden IP")])]]))!)).toBe("403 Forbidden IP");
  });

  it("says when nothing answers, and when a web proxy holds the TLS port", async () => {
    const silent = createSocket("udp4");
    await new Promise<void>((r) => silent.bind(0, "127.0.0.1", r));
    const proxy = createServer((s) => { s.on("error", () => undefined); s.once("data", () => s.end("HTTP/1.1 400 Bad Request\r\n\r\n")); });
    await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", r));
    const lines = await checkRelay({ host: "127.0.0.1", secret: "s", port: silent.address().port, tlsPort: (proxy.address() as { port: number }).port, waitMs: 700 });
    expect(lines.map((l) => l.ok)).toEqual([false, false]);
    expect(lines[0].text).toContain("Nothing answers on UDP");
    expect(lines[1].text).toContain("not a web proxy");
    silent.close();
    proxy.close();
  });
});

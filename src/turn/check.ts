/**
 * Does the relay work, end to end? (`node dist/main.js turn-check`, run by `./setup.sh check`.)
 * It does what a presenter's browser and a station do, with credentials like theirs:
 *
 * 1. STUN over UDP 3478: is anything answering there at all.
 * 2. Two relay addresses (TURN Allocate), as a presenter and a station each hold one.
 * 3. A message from one relay address to the other. This is the route that must work for
 *    every station wherever it is.
 * 4. TURN over TLS on TURN_TLS_PORT: that it is coturn there and not a web proxy, and that
 *    a browser will accept its certificate.
 *
 * Only as much of STUN/TURN (RFC 5389, 5766) as that needs, over IPv4.
 */

import { createHash, createHmac, randomBytes } from "node:crypto";
import { createSocket, type Socket } from "node:dgram";
import { lookup } from "node:dns/promises";
import { connect as tlsConnect } from "node:tls";
import { turnCredential } from "../lib/secrets.js";

export interface CheckLine {
  ok: boolean;
  text: string;
}

const COOKIE = 0x2112a442;
const BINDING = 0x0001, ALLOCATE = 0x0003, REFRESH = 0x0004, PERMISSION = 0x0008, SEND = 0x0016, DATA = 0x0017;
const A_USERNAME = 0x0006, A_INTEGRITY = 0x0008, A_ERROR = 0x0009, A_LIFETIME = 0x000d, A_PEER = 0x0012, A_DATA = 0x0013,
  A_REALM = 0x0014, A_NONCE = 0x0015, A_RELAYED = 0x0016, A_TRANSPORT = 0x0019;

type Attr = [number, Buffer];

export interface Message {
  type: number;
  id: string;
  attrs: Map<number, Buffer>;
}

/** One STUN message; with `key`, signed (MESSAGE-INTEGRITY). */
export function encode(type: number, id: Buffer, attrs: Attr[], key?: Buffer): Buffer {
  const parts = attrs.map(([t, v]) => {
    const head = Buffer.alloc(4);
    head.writeUInt16BE(t, 0);
    head.writeUInt16BE(v.length, 2);
    return Buffer.concat([head, v, Buffer.alloc((4 - (v.length % 4)) % 4)]);
  });
  const body = Buffer.concat(parts);
  const head = Buffer.alloc(20);
  head.writeUInt16BE(type, 0);
  head.writeUInt32BE(COOKIE, 4);
  id.copy(head, 8);
  // The length counts the signature, which itself covers everything before it.
  head.writeUInt16BE(body.length + (key ? 24 : 0), 2);
  const plain = Buffer.concat([head, body]);
  if (!key) return plain;
  return Buffer.concat([plain, Buffer.from([0, A_INTEGRITY, 0, 20]), createHmac("sha1", key).update(plain).digest()]);
}

export function decode(b: Buffer): Message | null {
  if (b.length < 20 || b.readUInt32BE(4) !== COOKIE || b.length < 20 + b.readUInt16BE(2)) return null;
  const attrs = new Map<number, Buffer>();
  const end = 20 + b.readUInt16BE(2);
  for (let at = 20; at + 4 <= end; ) {
    const len = b.readUInt16BE(at + 2);
    if (at + 4 + len > end) return null;
    if (!attrs.has(b.readUInt16BE(at))) attrs.set(b.readUInt16BE(at), b.subarray(at + 4, at + 4 + len));
    at += 4 + len + ((4 - (len % 4)) % 4);
  }
  return { type: b.readUInt16BE(0), id: b.subarray(8, 20).toString("hex"), attrs };
}

/** The error in an answer ("403 Forbidden IP"); null when it is a success. */
export function errorOf(m: Message): string | null {
  if ((m.type & 0x0110) !== 0x0110) return null;
  const e = m.attrs.get(A_ERROR);
  return e && e.length >= 4 ? `${(e[2] & 7) * 100 + e[3]} ${e.subarray(4).toString("utf8")}`.trim() : "an error";
}

/** "a.b.c.d:port" of an XOR address attribute (IPv4). */
export function readAddress(v: Buffer): string {
  if (v.length < 8 || v[1] !== 1) return "?";
  const port = v.readUInt16BE(2) ^ (COOKIE >>> 16);
  const ip = (v.readUInt32BE(4) ^ COOKIE) >>> 0;
  return `${[24, 16, 8, 0].map((s) => (ip >>> s) & 255).join(".")}:${port}`;
}

class NoAnswer extends Error {}

/** One client of the relay, on its own UDP port. */
class Client {
  private socket: Socket;
  private waiting = new Map<string, (m: Message) => void>();
  private key: Buffer | undefined;
  private auth: Attr[] = [];
  relayed: Buffer | null = null;
  onData: (data: Buffer) => void = () => undefined;

  constructor(private ip: string, private port: number, private waitMs: number) {
    this.socket = createSocket("udp4");
    this.socket.on("error", () => undefined); // an unreachable host ends as "no answer"
    this.socket.on("message", (b) => {
      const m = decode(b);
      if (!m) return;
      if (m.type === DATA) this.onData(m.attrs.get(A_DATA) ?? Buffer.alloc(0));
      else this.waiting.get(m.id)?.(m);
    });
  }

  /** Ask, and again every half second (UDP may lose either way), until the time is up. */
  async ask(type: number, attrs: Attr[]): Promise<Message> {
    const id = randomBytes(12);
    const packet = encode(type, id, [...attrs, ...this.auth], this.key);
    const send = () => this.socket.send(packet, this.port, this.ip, () => undefined);
    return new Promise((resolve, reject) => {
      const again = setInterval(send, 500);
      const done = (then: () => void) => {
        clearInterval(again);
        clearTimeout(over);
        this.waiting.delete(id.toString("hex"));
        then();
      };
      const over = setTimeout(() => done(() => reject(new NoAnswer())), this.waitMs);
      this.waiting.set(id.toString("hex"), (m) => done(() => resolve(m)));
      send();
    });
  }

  /** A relay address; the error in words when the relay refuses one. */
  async allocate(username: string, password: string): Promise<string | null> {
    const want: Attr[] = [[A_TRANSPORT, Buffer.from([17, 0, 0, 0])]];
    const first = await this.ask(ALLOCATE, want); // refused with the realm and nonce to sign with
    const realm = first.attrs.get(A_REALM), nonce = first.attrs.get(A_NONCE);
    if (!realm || !nonce) return errorOf(first) ?? "it did not ask for a sign-in";
    this.key = createHash("md5").update(`${username}:${realm.toString("utf8")}:${password}`).digest();
    this.auth = [[A_USERNAME, Buffer.from(username)], [A_REALM, realm], [A_NONCE, nonce]];
    const got = await this.ask(ALLOCATE, want);
    // The attribute is kept as it came: with an IPv4 address its coding does not depend on the message.
    this.relayed = got.attrs.get(A_RELAYED) ?? null;
    return errorOf(got) ?? (this.relayed ? null : "it gave no relay address");
  }

  async permit(peer: Buffer): Promise<string | null> {
    return errorOf(await this.ask(PERMISSION, [[A_PEER, peer]]));
  }

  sendTo(peer: Buffer, data: Buffer) {
    this.socket.send(encode(SEND, randomBytes(12), [[A_PEER, peer], [A_DATA, data]]), this.port, this.ip, () => undefined);
  }

  /** Give the relay address back, and close. */
  async close() {
    if (this.relayed) {
      this.waitMs = 600;
      await this.ask(REFRESH, [[A_LIFETIME, Buffer.alloc(4)]]).catch(() => undefined);
    }
    this.socket.close();
  }
}

/** Data sent from one relay address arrives at the other, or not in time. */
async function carries(from: Client, to: Client, waitMs: number): Promise<boolean> {
  const data = randomBytes(16);
  return new Promise((resolve) => {
    const send = () => from.sendTo(to.relayed!, data);
    const again = setInterval(send, 300);
    const over = setTimeout(() => finish(false), waitMs);
    const finish = (ok: boolean) => {
      clearInterval(again);
      clearTimeout(over);
      resolve(ok);
    };
    to.onData = (got) => {
      if (got.equals(data)) finish(true);
    };
    send();
  });
}

/** TLS on `port`: that a TURN server is behind it, and what a browser would say of its certificate. */
async function checkTls(host: string, ip: string, port: number, waitMs: number): Promise<CheckLine> {
  const where = `TURN over TLS on TCP ${port}`;
  return new Promise((resolve) => {
    const id = randomBytes(12);
    let secure = false;
    const finish = (ok: boolean, text: string) => {
      clearTimeout(over);
      sock.destroy();
      resolve({ ok, text });
    };
    const over = setTimeout(() => finish(false, secure
      ? `${where}: something answers there, but it is not the relay (a web proxy?). TURN_TLS_PORT must be a port forwarded straight to the relay.`
      : `${where}: no answer. Is TCP ${port} open on the relay's firewall and forwarded to it?`), waitMs);
    const sock = tlsConnect({ host: ip, port, servername: host, rejectUnauthorized: false }, () => {
      secure = true;
      sock.write(encode(BINDING, id, []));
    });
    sock.on("data", (b) => {
      if (decode(b)?.id !== id.toString("hex")) return; // a proxy's error page, say: the timer says so
      if (sock.authorized) finish(true, `${where} works, with a certificate browsers accept.`);
      else finish(false, `${where} answers, but browsers refuse its certificate (${String(sock.authorizationError)}). A test certificate? If so, choose production in ./setup.sh platform.`);
    });
    const closed = (why: string) => finish(false, secure
      ? `${where}: something answers there, but it is not the relay (a web proxy?). TURN_TLS_PORT must be a port forwarded straight to the relay.`
      : `${where}: ${why}. Is coturn running with its certificate, and is it the relay on that port and not a web proxy?`);
    sock.on("error", (e) => closed(e.message));
    sock.on("end", () => closed("the connection was closed"));
  });
}

export async function checkRelay(o: { host: string; secret: string; tlsPort: number; port?: number; waitMs?: number }): Promise<CheckLine[]> {
  const lines: CheckLine[] = [];
  const port = o.port ?? 3478, waitMs = o.waitMs ?? 4000;
  let ip: string;
  try {
    ip = (await lookup(o.host, 4)).address;
  } catch {
    return [{ ok: false, text: `${o.host} is not found: add an A record to the relay's public address.` }];
  }
  // Twelve relay addresses at once are allowed per name (user-quota); this name is only the check's.
  const { username, credential } = turnCredential(o.secret, `setup-check-${randomBytes(4).toString("hex")}`, 600);
  const a = new Client(ip, port, waitMs), b = new Client(ip, port, waitMs);
  try {
    await a.ask(BINDING, []);
    lines.push({ ok: true, text: `The relay answers on UDP ${port} (${ip}).` });
    const refused = (await a.allocate(username, credential)) ?? (await b.allocate(username, credential));
    if (refused) {
      lines.push({ ok: false, text: refused.startsWith("401")
        ? "The relay refuses the platform's credentials (401): TURN_SHARED_SECRET differs between the platform's .env and deploy/turn/.env on the relay."
        : `The relay gives no relay address: ${refused}.` });
    } else {
      const at = readAddress(a.relayed!);
      lines.push({ ok: true, text: `It accepts the platform's credentials and gives relay addresses (${at}).` });
      const no = (await a.permit(b.relayed!)) ?? (await b.permit(a.relayed!));
      if (no) {
        lines.push({ ok: false, text: no.startsWith("403")
          ? "The relay refuses its own address (403), so a presenter on it cannot reach a station on it. Check TURN_EXTERNAL_IP (PUBLIC/PRIVATE, this machine's own LAN address) in deploy/turn/.env on the relay."
          : `One relay address may not talk to another: ${no}.` });
      } else {
        const both = (await carries(a, b, waitMs)) && (await carries(b, a, waitMs));
        lines.push(both
          ? { ok: true, text: "Audio passes from one relay address to another, both ways: any station can be reached through it." }
          : { ok: false, text: "Nothing passes from one relay address to another. Check TURN_EXTERNAL_IP (PUBLIC/PRIVATE) in deploy/turn/.env on the relay." });
      }
    }
  } catch (e) {
    if (!(e instanceof NoAnswer)) throw e;
    lines.push(lines.length
      ? { ok: false, text: "The relay stopped answering part of the way through: see its log." }
      : { ok: false, text: `Nothing answers on UDP ${port} at ${ip}. Is coturn running, UDP ${port} open on its machine's firewall (ufw), and forwarded to it on the router?` });
  } finally {
    await Promise.all([a.close(), b.close()]);
  }
  lines.push(await checkTls(o.host, ip, o.tlsPort, waitMs));
  return lines;
}

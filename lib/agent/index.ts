import ObjC from "frida-objc-bridge";
import { AgentApi } from "./interfaces.js";

const nw = Process.getModuleByName("Network");
const ne = Process.getModuleByName("NetworkExtension");

class Agent implements AgentApi {
    public async init(): Promise<void> {
        console.log(`Hello World from PID: ${Process.id}`);
    }
}

const agent = new Agent();
rpc.exports = Object.getPrototypeOf(agent);

interface CapturedPacket {
    tsMs: number;
    data: ArrayBuffer;
    direction: "read" | "write";
    comment?: string;
}

interface VirtualInterface {
    createdAt: number;
    name?: string;
    packets: CapturedPacket[];
}

const ifaces = new Map<string, VirtualInterface>();
const hookedHandlers = new Set<string>();

const readHandler: InvocationListenerCallbacks = {
    onEnter(args) {
        const handle = args[1];
        const iface = findIface(handle);
        if (iface === null) {
            return;
        }

        const n = args[6].toUInt32();
        const headerSize = readU32Array(args[2], n);
        const packetPtrs = readPointerArray(args[4], n);
        const packetSizes = readU64Array(args[5], n);

        console.log(`onVirtualInterfaceReadMultipleIPPacketsHandler() iface=${handle} n=${n} headerSize=${JSON.stringify(headerSize)}`);

        for (let i = 0; i !== n; i++) {
            const size = Number(packetSizes[i]);
            const data = packetPtrs[i].readByteArray(size);
            if (data === null) {
                continue;
            }

            const summary = summarizePacket(data);
            const header = headerSize[i] ?? 0;

            iface.packets.push({
                tsMs: Date.now(),
                data,
                direction: "read",
                comment: `read hdr=${header}${summary !== null ? " " + summary : ""}`,
            });

            console.log(`  [read#${i}] size=${size} hdr=${header}${summary !== null ? ` ${summary}` : ""}`);
        }
    }
};

const nwHandlers: Record<string, InvocationListenerCallbacks> = {
    nw_connection_send: {
        onEnter(args) {
            const details = {
                connection: args[0],
                is_complete: !!args[3].toInt32(),
            };
            const content = new ObjC.Object(args[1]);
            const contentBuf = content.bytes().readByteArray(content.length());
            const contentDump = hexdump(contentBuf, { ansi: true });
            console.log(`nw_connection_send(${JSON.stringify(details)})\n\t${contentDump}`);

            const length = content.length();
        }
    },
    nw_connection_receive: {
        onEnter(args) {
            const connection = args[0];

            const details = {
                connection,
                minimum_incomplete_length: args[1].toUInt32(),
                maximum_length: args[2].toUInt32(),
            };
            console.log(`nw_connection_receive(${JSON.stringify(details)})`);

            const handler = args[3].add(16).readPointer();
            const id = handler.strip().toString();
            if (!hookedHandlers.has(id)) {
                hookedHandlers.add(id);
                Interceptor.attach(handler, function (args) {
                    const content = new ObjC.Object(args[1]);
                    const contentBuf = content.bytes().readByteArray(content.length());
                    const contentDump = hexdump(contentBuf, { ansi: true });
                    console.log(`nw_connection_receive() completed:\n\t${contentDump}`);
                });
            }
        },
    }
};

const neHandlers: Record<string, InvocationListenerCallbacks> = {
    NEVirtualInterfaceCreateWithOptions: {
        onEnter(args) {
            const options = new ObjC.Object(args[2]);
            console.log(`NEVirtualInterfaceCreateWithOptions() options=${options}`);
        },
        onLeave(retval) {
            console.log(`NEVirtualInterfaceCreateWithOptions() returned ${retval}`);
            if (!retval.isNull()) {
                const key = retval.toString();
                ifaces.set(key, {
                    createdAt: Date.now(),
                    packets: [],
                });
            }
        }
    },

    NEVirtualInterfaceCopyName: {
        onEnter(args) {
            this.handle = args[0];
        },
        onLeave(retval) {
            const handle = this.handle as NativePointer;
            const iface = findIface(handle);
            if (iface === null || retval.isNull()) {
                return;
            }

            const name = new ObjC.Object(retval).toString();
            iface.name = name;
            console.log(`NEVirtualInterfaceCopyName() iface=${handle} name=${name}`);
        }
    },

    NEVirtualInterfaceCopyIPStateDictionary: {
        onEnter(args) {
            this.handle = args[0];
        },
        onLeave(retval) {
            const handle = this.handle as NativePointer;
            const iface = findIface(handle);
            if (iface === null || retval.isNull()) {
                return;
            }

            const ipState = new ObjC.Object(retval).toString();
            console.log(`NEVirtualInterfaceCopyIPStateDictionary() iface=${handle} ipState=${ipState}`);
        }
    },

    NEVirtualInterfaceSetMaxPendingPackets: {
        onEnter(args) {
            const handle = args[0];
            const iface = findIface(handle);
            if (iface === null) {
                return;
            }

            const n = args[1].toUInt32();
            console.log(`NEVirtualInterfaceSetMaxPendingPackets() iface=${handle} n=${n}`);
        }
    },

    NEVirtualInterfaceSetReadMultipleIPPacketsHandler: {
        onEnter(args) {
            const handle = args[0];
            const iface = findIface(handle);
            if (iface === null) {
                return;
            }

            const handler = args[1].add(16).readPointer();
            console.log(`NEVirtualInterfaceSetReadMultipleIPPacketsHandler() iface=${handle} handler=${DebugSymbol.fromAddress(handler)}`);

            const handlerKey = handler.toString();
            if (!hookedHandlers.has(handlerKey)) {
                Interceptor.attach(handler, readHandler);
                hookedHandlers.add(handlerKey);
            }
        }
    },

    NEVirtualInterfaceReadyToReadMultiple: {
        onEnter(args) {
            this.handle = args[0];
        },
        onLeave(retval) {
            const handle = this.handle as NativePointer;
            const iface = findIface(handle);
            if (iface === null) {
                return;
            }

            const delta = Date.now() - iface.createdAt;
            console.log(`[+${delta} ms] NEVirtualInterfaceReadyToReadMultiple() iface=${handle} retval=${retval}`);
        },
    },

    NEVirtualInterfaceWriteMultipleIPPackets: {
        onEnter(args) {
            const handle = args[0];
            const iface = findIface(handle);
            if (iface === null) {
                return;
            }

            const n = args[4].toUInt32();
            const headerSize = readU32Array(args[1], n);
            const packetData = readPointerArray(args[2], n);
            const packetSize = readU64Array(args[3], n);

            const delta = Date.now() - iface.createdAt;
            console.log(`[+${delta} ms] NEVirtualInterfaceWriteMultipleIPPackets() iface=${handle} n=${n} headerSize=${JSON.stringify(headerSize)}`);

            for (let i = 0; i !== n; i++) {
                const size = Number(packetSize[i]);
                const data = packetData[i].readByteArray(size);
                if (data === null) {
                    continue;
                }

                const summary = summarizePacket(data);
                const header = headerSize[i] ?? 0;

                iface.packets.push({
                    tsMs: Date.now(),
                    data,
                    direction: "write",
                    comment: `write hdr=${header}${summary !== null ? " " + summary : ""}`,
                });

                console.log(`  [write#${i}] size=${size} hdr=${header}${summary !== null ? ` ${summary}` : ""}`);
            }
        }
    },

    NEVirtualInterfaceInvalidate: {
        onEnter(args) {
            this.handle = args[0];
        },
        onLeave(_retval) {
            const handle = this.handle as NativePointer;
            const key = handle.toString();
            const iface = ifaces.get(key);
            if (iface === undefined) {
                return;
            }

            try {
                const pcapng = buildPcapng(iface);
                const name = iface.name ?? "unknown";

                console.log(`NEVirtualInterfaceInvalidate() iface=${handle} name=${name} packets=${iface.packets.length} sending pcapng (${pcapng.byteLength} bytes)`);

                send({
                    type: "pcapng",
                    iface: key,
                    name,
                    packetCount: iface.packets.length,
                    format: "pcapng",
                    linktype: 101,
                }, pcapng);
            } finally {
                ifaces.delete(key);
            }
        }
    }
};

function findIface(iface: NativePointer): VirtualInterface | null {
    return ifaces.get(iface.toString()) ?? null;
}

function makeGenericNwHandler(methodName: string): InvocationListenerCallbacks {
    return {
        onEnter(args) {
            console.log(`${methodName}()`);
        }
    };
}

function makeGenericNeHandler(methodName: string): InvocationListenerCallbacks {
    return {
        onEnter(args) {
            if (!methodName.startsWith("NEVirtualInterfaceCreate")) {
                const iface = args[0];
                if (!findIface(iface)) {
                    return;
                }
            }

            console.log(`${methodName}()`);
        }
    };
}

for (const { name, address } of nw.enumerateExports().filter(e => e.name.startsWith("nw_connection_") && e.type === "function")) {
    const handler = nwHandlers[name] || makeGenericNwHandler(name);
    Interceptor.attach(address, handler);
}

for (const { name, address } of ne.enumerateExports().filter(e => e.name.startsWith("NEVirtualInterface") && e.type === "function")) {
    const handler = neHandlers[name] || makeGenericNeHandler(name);
    Interceptor.attach(address, handler);
}

function readU32Array(arr: NativePointer, n: number): number[] {
    const result: number[] = [];
    let cur = arr;
    for (let i = 0; i !== n; i++) {
        result.push(cur.readU32());
        cur = cur.add(4);
    }
    return result;
}

function readPointerArray(arr: NativePointer, n: number): NativePointer[] {
    const result: NativePointer[] = [];
    let cur = arr;
    for (let i = 0; i !== n; i++) {
        result.push(cur.readPointer());
        cur = cur.add(Process.pointerSize);
    }
    return result;
}

function readU64Array(arr: NativePointer, n: number): UInt64[] {
    const result: UInt64[] = [];
    let cur = arr;
    for (let i = 0; i !== n; i++) {
        result.push(cur.readU64());
        cur = cur.add(8);
    }
    return result;
}

function buildPcapng(iface: VirtualInterface): ArrayBuffer {
    const packets = iface.packets;

    const blocks: Uint8Array[] = [];

    blocks.push(makeSectionHeaderBlock());
    blocks.push(makeInterfaceDescriptionBlock(iface.name ?? "unknown"));

    for (const pkt of packets) {
        blocks.push(makeEnhancedPacketBlock(pkt));
    }

    let total = 0;
    for (const b of blocks) {
        total += b.byteLength;
    }

    const out = new Uint8Array(total);
    let off = 0;
    for (const b of blocks) {
        out.set(b, off);
        off += b.byteLength;
    }

    return out.buffer;
}

function makeSectionHeaderBlock(): Uint8Array {
    const totalLength = 28;
    const buf = new ArrayBuffer(totalLength);
    const view = new DataView(buf);

    view.setUint32(0, 0x0a0d0d0a, true); // SHB block type
    view.setUint32(4, totalLength, true);
    view.setUint32(8, 0x1a2b3c4d, true); // byte-order magic
    view.setUint16(12, 1, true);         // major
    view.setUint16(14, 0, true);         // minor

    // section length = -1 (unknown), 64-bit signed
    view.setUint32(16, 0xffffffff, true);
    view.setUint32(20, 0xffffffff, true);

    view.setUint32(24, totalLength, true);

    return new Uint8Array(buf);
}

function makeInterfaceDescriptionBlock(name: string): Uint8Array {
    const options: Uint8Array[] = [];

    // if_name option (code 2)
    options.push(makeOption(2, encodeUtf8(name)));

    // end of options
    options.push(makeOption(0, new Uint8Array(0)));

    const optionsSize = sumByteLengths(options);
    const totalLength = 20 + optionsSize; // fixed 16-byte body + trailing length

    const buf = new ArrayBuffer(totalLength);
    const view = new DataView(buf);
    const bytes = new Uint8Array(buf);

    view.setUint32(0, 0x00000001, true); // IDB block type
    view.setUint32(4, totalLength, true);
    view.setUint16(8, 101, true);        // LINKTYPE_RAW
    view.setUint16(10, 0, true);         // reserved
    view.setUint32(12, 0xffff, true);    // snaplen

    let off = 16;
    for (const opt of options) {
        bytes.set(opt, off);
        off += opt.byteLength;
    }

    view.setUint32(totalLength - 4, totalLength, true);

    return bytes;
}

function makeEnhancedPacketBlock(pkt: CapturedPacket): Uint8Array {
    const packetData = new Uint8Array(pkt.data);
    const capturedLen = packetData.byteLength;
    const paddedPacketLen = pad4(capturedLen);

    const options: Uint8Array[] = [];

    // epb_flags option (code 2)
    const flagsBuf = new ArrayBuffer(4);
    new DataView(flagsBuf).setUint32(
        0,
        pkt.direction === "read" ? 1 : 2,
        true
    );
    options.push(makeOption(2, new Uint8Array(flagsBuf)));

    // opt_comment option (code 1)
    const comment = encodeUtf8(pkt.comment ?? pkt.direction);
    options.push(makeOption(1, comment));

    // end-of-options
    options.push(makeOption(0, new Uint8Array(0)));

    const optionsSize = sumByteLengths(options);
    const totalLength = 32 + paddedPacketLen + optionsSize;

    const buf = new ArrayBuffer(totalLength);
    const view = new DataView(buf);
    const bytes = new Uint8Array(buf);

    const tsUs = BigInt(pkt.tsMs) * 1000n;
    const tsHigh = Number((tsUs >> 32n) & 0xffffffffn);
    const tsLow = Number(tsUs & 0xffffffffn);

    view.setUint32(0, 0x00000006, true); // EPB block type
    view.setUint32(4, totalLength, true);
    view.setUint32(8, 0, true);          // interface id
    view.setUint32(12, tsHigh, true);
    view.setUint32(16, tsLow, true);
    view.setUint32(20, capturedLen, true);
    view.setUint32(24, capturedLen, true);

    let off = 28;

    bytes.set(packetData, off);
    off += paddedPacketLen;

    for (const opt of options) {
        bytes.set(opt, off);
        off += opt.byteLength;
    }

    view.setUint32(totalLength - 4, totalLength, true);

    return bytes;
}

function makeOption(code: number, value: Uint8Array): Uint8Array {
    const valueLen = value.byteLength;
    const paddedLen = pad4(valueLen);
    const totalLen = 4 + paddedLen;

    const buf = new ArrayBuffer(totalLen);
    const view = new DataView(buf);
    const bytes = new Uint8Array(buf);

    view.setUint16(0, code, true);
    view.setUint16(2, valueLen, true);
    bytes.set(value, 4);

    return bytes;
}

function pad4(n: number): number {
    return (n + 3) & ~3;
}

function sumByteLengths(chunks: Uint8Array[]): number {
    let total = 0;
    for (const c of chunks) {
        total += c.byteLength;
    }
    return total;
}

function encodeUtf8(str: string): Uint8Array {
    const out = new Uint8Array(str.length);
    for (let i = 0; i < str.length; i++) {
        out[i] = str.charCodeAt(i);
    }
    return out;
}

function summarizePacket(buf: ArrayBuffer): string | null {
    const bytes = new Uint8Array(buf);
    if (bytes.length < 1) {
        return null;
    }

    const version = bytes[0] >> 4;
    if (version === 6) {
        return summarizeIpv6(bytes);
    }
    if (version === 4) {
        return summarizeIpv4(bytes);
    }

    return `unknown ver=${version} len=${bytes.length}`;
}

function summarizeIpv6(bytes: Uint8Array): string {
    if (bytes.length < 40) {
        return `ipv6 truncated len=${bytes.length}`;
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const payloadLen = view.getUint16(4, false);
    const nextHeader = bytes[6];
    const hopLimit = bytes[7];
    const src = formatIpv6(bytes, 8);
    const dst = formatIpv6(bytes, 24);

    if (nextHeader === 6) {
        return summarizeTcp(bytes, 40, `ipv6 ${src} -> ${dst} plen=${payloadLen} hlim=${hopLimit}`);
    }
    if (nextHeader === 17) {
        return summarizeUdp(bytes, 40, `ipv6 ${src} -> ${dst} plen=${payloadLen} hlim=${hopLimit}`);
    }

    return `ipv6 ${src} -> ${dst} nh=${nextHeader} plen=${payloadLen} hlim=${hopLimit}`;
}

function summarizeIpv4(bytes: Uint8Array): string {
    if (bytes.length < 20) {
        return `ipv4 truncated len=${bytes.length}`;
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const ihl = (bytes[0] & 0x0f) * 4;
    if (bytes.length < ihl) {
        return `ipv4 truncated ihl=${ihl} len=${bytes.length}`;
    }

    const totalLen = view.getUint16(2, false);
    const proto = bytes[9];
    const ttl = bytes[8];
    const src = formatIpv4(bytes, 12);
    const dst = formatIpv4(bytes, 16);

    if (proto === 6) {
        return summarizeTcp(bytes, ihl, `ipv4 ${src} -> ${dst} len=${totalLen} ttl=${ttl}`);
    }
    if (proto === 17) {
        return summarizeUdp(bytes, ihl, `ipv4 ${src} -> ${dst} len=${totalLen} ttl=${ttl}`);
    }

    return `ipv4 ${src} -> ${dst} proto=${proto} len=${totalLen} ttl=${ttl}`;
}

function summarizeTcp(bytes: Uint8Array, off: number, prefix: string): string {
    if (bytes.length < off + 20) {
        return `${prefix} tcp truncated len=${bytes.length - off}`;
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const sport = view.getUint16(off + 0, false);
    const dport = view.getUint16(off + 2, false);
    const seq = view.getUint32(off + 4, false);
    const ack = view.getUint32(off + 8, false);
    const dataOffset = (bytes[off + 12] >> 4) * 4;
    const flagsByte = bytes[off + 13];
    const win = view.getUint16(off + 14, false);

    const payloadLen = Math.max(0, bytes.length - off - dataOffset);

    return `${prefix} tcp ${sport} -> ${dport} seq=${seq} ack=${ack} flags=${formatTcpFlags(flagsByte)} win=${win} payload=${payloadLen}`;
}

function summarizeUdp(bytes: Uint8Array, off: number, prefix: string): string {
    if (bytes.length < off + 8) {
        return `${prefix} udp truncated len=${bytes.length - off}`;
    }

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const sport = view.getUint16(off + 0, false);
    const dport = view.getUint16(off + 2, false);
    const len = view.getUint16(off + 4, false);

    return `${prefix} udp ${sport} -> ${dport} len=${len}`;
}

function formatTcpFlags(flags: number): string {
    const parts: string[] = [];
    if ((flags & 0x01) !== 0) parts.push("FIN");
    if ((flags & 0x02) !== 0) parts.push("SYN");
    if ((flags & 0x04) !== 0) parts.push("RST");
    if ((flags & 0x08) !== 0) parts.push("PSH");
    if ((flags & 0x10) !== 0) parts.push("ACK");
    if ((flags & 0x20) !== 0) parts.push("URG");
    if ((flags & 0x40) !== 0) parts.push("ECE");
    if ((flags & 0x80) !== 0) parts.push("CWR");
    return parts.length !== 0 ? parts.join(",") : "none";
}

function formatIpv4(bytes: Uint8Array, off: number): string {
    return `${bytes[off]}.${bytes[off + 1]}.${bytes[off + 2]}.${bytes[off + 3]}`;
}

function formatIpv6(bytes: Uint8Array, off: number): string {
    const parts: string[] = [];
    for (let i = 0; i !== 16; i += 2) {
        const part = ((bytes[off + i] << 8) | bytes[off + i + 1]).toString(16);
        parts.push(part);
    }
    return parts.join(":");
}
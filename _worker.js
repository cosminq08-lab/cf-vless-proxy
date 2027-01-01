import { connect } from 'cloudflare:sockets';

let cachedAutoUUID = null;
let proxyIP = '';

export default {
  async fetch(request, env, ctx) {
    try {
      proxyIP = env.PROXYIP || proxyIP;
      const host = request.headers.get('Host') || 'example.pages.dev';
      const userID = await resolveUUID(env, host);

      const upgradeHeader = request.headers.get('Upgrade');
      if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
        const url = new URL(request.url);
        if (url.pathname === '/') {
          return new Response(`OK\nUUID: ${userID}\nConfig: https://${host}/${userID}\n`, {
            status: 200,
            headers: { 'Content-Type': 'text/plain;charset=utf-8' },
          });
        }
        if (url.pathname === `/${userID}` || url.pathname === '/sub') {
          const vlessConfig = getVLESSConfig(userID, host);
          return new Response(vlessConfig, {
            status: 200,
            headers: { 'Content-Type': 'text/plain;charset=utf-8' },
          });
        }
        return new Response('Not found', { status: 404 });
      }

      return await vlessOverWSHandler(request, userID);
    } catch (err) {
      return new Response(err && err.message ? err.message : String(err), { status: 500 });
    }
  },
};

async function resolveUUID(env, host) {
  if (env && typeof env.UUID === 'string' && env.UUID.trim().length > 0) {
    return env.UUID.trim().toLowerCase();
  }
  if (cachedAutoUUID) return cachedAutoUUID;

  const seed = (env && env.UUID_SEED) ? String(env.UUID_SEED) : `auto-vless:${host}`;
  const data = new TextEncoder().encode(seed);
  const digest = await crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(digest).slice(0, 16);
  // RFC 4122 v4 format
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  cachedAutoUUID = stringifyUUID(bytes);
  return cachedAutoUUID;
}

function getVLESSConfig(id, hostName) {
  return `vless://${id}@${hostName}:443?encryption=none&security=tls&sni=${hostName}&type=ws&host=${hostName}&path=%2F%3Fed%3D2048#CF-Auto-VLESS`;
}

async function vlessOverWSHandler(request, userID) {
  const webSocketPair = new WebSocketPair();
  const [client, webSocket] = Object.values(webSocketPair);
  webSocket.accept();

  const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
  const readableWebSocketStream = makeReadableWebSocketStream(webSocket, earlyDataHeader);

  let remoteSocketWrapper = { value: null };

  readableWebSocketStream.pipeTo(new WritableStream({
    async write(chunk) {
      if (remoteSocketWrapper.value) {
        const writer = remoteSocketWrapper.value.writable.getWriter();
        await writer.write(chunk);
        writer.releaseLock();
        return;
      }

      const {
        hasError,
        message,
        portRemote = 443,
        addressRemote = '',
        rawDataIndex,
        vlessVersion = new Uint8Array([0, 0]),
        isUDP,
      } = processVlessHeader(chunk, userID);

      if (hasError) throw new Error(message);
      if (isUDP && portRemote !== 53) throw new Error('UDP diňe 53-nji port üçin goldanýar');

      const vlessResponseHeader = new Uint8Array([vlessVersion[0], 0]);
      const rawClientData = chunk.slice(rawDataIndex);

      await handleTCPOutBound(
        remoteSocketWrapper,
        addressRemote,
        portRemote,
        rawClientData,
        webSocket,
        vlessResponseHeader
      );
    },
    close() {},
    abort() {},
  })).catch(() => safeCloseWebSocket(webSocket));

  return new Response(null, { status: 101, webSocket: client });
}

async function handleTCPOutBound(remoteSocket, addressRemote, portRemote, rawClientData, webSocket, vlessResponseHeader) {
  async function connectAndWrite(address, port) {
    const tcpSocket = connect({ hostname: address, port });
    remoteSocket.value = tcpSocket;
    const writer = tcpSocket.writable.getWriter();
    await writer.write(rawClientData);
    writer.releaseLock();
    return tcpSocket;
  }

  async function retry() {
    const tcpSocket = await connectAndWrite(proxyIP || addressRemote, portRemote);
    tcpSocket.closed.catch(() => {}).finally(() => safeCloseWebSocket(webSocket));
    remoteSocketToWS(tcpSocket, webSocket, vlessResponseHeader, null);
  }

  const tcpSocket = await connectAndWrite(addressRemote, portRemote);
  remoteSocketToWS(tcpSocket, webSocket, vlessResponseHeader, retry);
}

function makeReadableWebSocketStream(webSocketServer, earlyDataHeader) {
  let cancelFlag = false;
  return new ReadableStream({
    start(controller) {
      webSocketServer.addEventListener('message', (e) => {
        if (!cancelFlag) controller.enqueue(e.data);
      });
      webSocketServer.addEventListener('close', () => {
        safeCloseWebSocket(webSocketServer);
        if (!cancelFlag) controller.close();
      });
      webSocketServer.addEventListener('error', (err) => controller.error(err));

      const { earlyData, error } = base64ToArrayBuffer(earlyDataHeader);
      if (error) controller.error(error);
      else if (earlyData) controller.enqueue(earlyData);
    },
    cancel() {
      cancelFlag = true;
      safeCloseWebSocket(webSocketServer);
    },
  });
}

function processVlessHeader(vlessBuffer, userID) {
  if (vlessBuffer.byteLength < 24) return { hasError: true, message: 'invalid data' };
  const version = new Uint8Array(vlessBuffer.slice(0, 1));
  const uuidBytes = new Uint8Array(vlessBuffer.slice(1, 17));
  if (stringifyUUID(uuidBytes) !== userID.toLowerCase()) return { hasError: true, message: 'invalid user' };

  const optLength = new Uint8Array(vlessBuffer.slice(17, 18))[0];
  const command = new Uint8Array(vlessBuffer.slice(18 + optLength, 19 + optLength))[0];
  if (command !== 1 && command !== 2) return { hasError: true, message: 'unsupported command' };

  const portIndex = 19 + optLength;
  const portRemote = new DataView(vlessBuffer.slice(portIndex, portIndex + 2)).getUint16(0);

  let addressIndex = portIndex + 2;
  const addressType = new Uint8Array(vlessBuffer.slice(addressIndex, addressIndex + 1))[0];
  let addressLength = 0;
  let addressValueIndex = addressIndex + 1;
  let addressValue = '';

  if (addressType === 1) {
    addressLength = 4;
    addressValue = new Uint8Array(vlessBuffer.slice(addressValueIndex, addressValueIndex + 4)).join('.');
  } else if (addressType === 2) {
    addressLength = new Uint8Array(vlessBuffer.slice(addressValueIndex, addressValueIndex + 1))[0];
    addressValueIndex += 1;
    addressValue = new TextDecoder().decode(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength));
  } else if (addressType === 3) {
    addressLength = 16;
    const view = new DataView(vlessBuffer.slice(addressValueIndex, addressValueIndex + 16));
    const parts = [];
    for (let i = 0; i < 8; i++) parts.push(view.getUint16(i * 2).toString(16));
    addressValue = parts.join(':');
  } else {
    return { hasError: true, message: 'invalid addressType' };
  }

  return {
    hasError: false,
    addressRemote: addressValue,
    portRemote,
    rawDataIndex: addressValueIndex + addressLength,
    vlessVersion: version,
    isUDP: command === 2,
  };
}

async function remoteSocketToWS(remoteSocket, webSocket, vlessResponseHeader, retry) {
  let hasIncomingData = false;
  await remoteSocket.readable.pipeTo(new WritableStream({
    async write(chunk) {
      hasIncomingData = true;
      if (webSocket.readyState !== 1) throw new Error('WebSocket closed');
      if (vlessResponseHeader) {
        const blob = new Blob([vlessResponseHeader, chunk]);
        webSocket.send(await blob.arrayBuffer());
        vlessResponseHeader = null;
      } else {
        webSocket.send(chunk);
      }
    },
  })).catch(() => safeCloseWebSocket(webSocket));

  if (!hasIncomingData && retry) retry();
}

function base64ToArrayBuffer(base64Str) {
  if (!base64Str) return { error: null };
  try {
    const normalized = base64Str.replace(/-/g, '+').replace(/_/g, '/');
    const decoded = atob(normalized);
    return { earlyData: Uint8Array.from(decoded, (c) => c.charCodeAt(0)).buffer, error: null };
  } catch (error) {
    return { error };
  }
}

function safeCloseWebSocket(socket) {
  try {
    if (socket.readyState === 1 || socket.readyState === 2) socket.close();
  } catch {}
}

function stringifyUUID(arr) {
  const hex = Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

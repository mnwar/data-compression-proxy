// proxy-auth.js
const http = require("http");
const https = require("https");
const net = require("net");
const url = require("url");
const { Transform } = require("stream");
const AUTH_USER = process.env.PROXY_USER || "menuser";
const AUTH_PASS = process.env.PROXY_PASS || "p@ssw0rd99";

const counter = (req) => {
  return new Transform({
    transform(chunk, encoding, callback) {
      this.bytes = (this.bytes || 0) + chunk.length;
      this.push(chunk);
      callback();
    },
    flush(callback) {
      console.log(
        `[HTTP] ${req.method} ${req.url} → ${this.bytes || 0} bytes`
      );
      callback();
    },
  });
};

// Helper: check Proxy-Authorization header (Basic)
function checkAuthHeader(header) {
  if (!header) return false;
  // header looks like: "Basic base64(user:pass)"
  const parts = header.split(" ");
  if (parts.length !== 2 || parts[0] !== "Basic") return false;
  try {
    const decoded = Buffer.from(parts[1], "base64").toString();
    const [user, pass] = decoded.split(":");
    console.log(`Auth attempt with user: ${decoded}`);
    return user === AUTH_USER && pass === AUTH_PASS;
  } catch (e) {
    return false;
  }
}

function sendProxyAuthRequiredHTTP(res) {
  res.writeHead(407, { "Proxy-Authenticate": 'Basic realm="Proxy"' });
  res.end("Proxy authentication required");
}

function sendProxyAuthRequiredCONNECT(clientSocket) {
  // 407 for CONNECT needs a full HTTP response, then close socket
  const res =
    "HTTP/1.1 407 Proxy Authentication Required\r\n" +
    'Proxy-Authenticate: Basic realm="Proxy"\r\n' +
    "Content-Length: 0\r\n\r\n";
  clientSocket.write(res);
  clientSocket.end();
}

const proxy = http.createServer((req, res) => {
  // HTTP request (not CONNECT)
  const auth = req.headers["proxy-authorization"];
  if (!checkAuthHeader(auth)) {
    return sendProxyAuthRequiredHTTP(res);
  }

  // Parse full URL (forward proxy style)
  const parsed = url.parse(req.url);
  const protocol = parsed.protocol === "https:" ? https : http;

  const options = {
    hostname: parsed.hostname,
    port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
    path: parsed.path,
    method: req.method,
    headers: req.headers,
  };

  // Remove proxy-authorization header before forwarding (optional)
  delete options.headers["proxy-authorization"];

  const proxyReq = protocol.request(options, (proxyRes) => {
    res.writeHead(proxyRes.statusCode, proxyRes.headers);

    proxyRes.pipe(counter).pipe(res, { end: true });
  });

  proxyReq.on("error", (err) => {
    res.writeHead(502);
    res.end("Proxy error: " + err.message);
  });

  req.pipe(proxyReq, { end: true });
});

// Handle HTTPS CONNECT (tunneling)
proxy.on("connect", (req, clientSocket, head) => {
  // req.url is "host:port"
  const auth = req.headers["proxy-authorization"];

  if (!checkAuthHeader(auth)) {
    return sendProxyAuthRequiredCONNECT(clientSocket);
  }
  console.log(`CONNECT to ${req.url}`);
  const [host, port] = req.url.split(":");
  const serverPort = parseInt(port, 10) || 443;

  const serverSocket = net.connect(serverPort, host, () => {
    clientSocket.write(
      "HTTP/1.1 200 Connection Established\r\n" +
        "Proxy-agent: Node-Proxy\r\n" +
        "\r\n"
    );
    // If there was any buffered data, forward it
    if (head && head.length) serverSocket.write(head);

    // Bi-directional piping
    const clientToServer = counter(req);
    const serverToClient = counter(req);
    serverSocket.pipe(clientToServer).pipe(clientSocket);
    clientSocket.pipe(serverToClient).pipe(serverSocket);
  });

  serverSocket.on("error", (err) => {
    clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n" + err.message);
  });
});

const PORT = process.env.PORT || 8000;
proxy.listen(PORT, () => {
  console.log(`Authenticated forward proxy listening on port ${PORT}`);
  //console.log(`Username: ${AUTH_USER}`);
});

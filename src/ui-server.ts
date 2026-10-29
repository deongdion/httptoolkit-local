// Local-only build: a tiny static file server that serves the bundled
// HTTP Toolkit UI (from the ui-dist resources directory) on 127.0.0.1.
//
// The upstream desktop app loads its UI remotely from
// https://app.httptoolkit.tech. This build instead bundles the UI and
// serves it locally, so the app works fully offline with no remote
// requests at all.
import * as http from 'http';
import * as fs from 'fs';
import * as path from 'path';
import getPort, { portNumbers } from 'get-port';

const MIME_TYPES: { [extension: string]: string } = {
    '.html': 'text/html; charset=utf-8',
    '.htm': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.mjs': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.map': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.webp': 'image/webp',
    '.ico': 'image/x-icon',
    '.woff': 'font/woff',
    '.woff2': 'font/woff2',
    '.ttf': 'font/ttf',
    '.otf': 'font/otf',
    '.eot': 'application/vnd.ms-fontobject',
    '.wasm': 'application/wasm',
    '.txt': 'text/plain; charset=utf-8',
    '.xml': 'application/xml'
};

/**
 * Starts a static file server for the UI build in `rootDir`, listening
 * only on localhost, and returns the URL it's serving from.
 */
export async function startUiServer(rootDir: string): Promise<string> {
    const root = path.resolve(rootDir);
    const indexHtml = path.join(root, 'index.html');

    if (!fs.existsSync(indexHtml)) {
        console.warn(`No bundled UI found at ${root}. The UI will fail to load.`);
    }

    const port = await getPort({
        port: portNumbers(25000, 26999)
    });

    const server = http.createServer((req, res) => {
        try {
            const url = new URL(req.url ?? '/', `http://127.0.0.1:${port}`);
            // Normalize & contain the path within the UI root:
            const safePath = path.normalize(url.pathname).replace(/^([/\\])+/, '');
            let filePath = path.join(root, safePath);

            if (!filePath.startsWith(root)) {
                // Shouldn't be possible after normalize, but be safe:
                res.writeHead(403);
                res.end('Forbidden');
                return;
            }

            if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
                // Single-page app: unknown routes fall back to index.html
                filePath = indexHtml;
            }

            const extension = path.extname(filePath).toLowerCase();
            res.setHeader('Content-Type', MIME_TYPES[extension] ?? 'application/octet-stream');
            // Always revalidate: this server is local & instant, and this
            // avoids stale-UI cache issues after app updates.
            res.setHeader('Cache-Control', 'no-cache');
            res.writeHead(200);
            fs.createReadStream(filePath).pipe(res);
        } catch (error) {
            console.warn(`UI server error for ${req.url}:`, error);
            if (!res.headersSent) res.writeHead(500);
            res.end('UI server error');
        }
    });

    await new Promise<void>((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, '127.0.0.1', () => {
            server.removeListener('error', reject);
            // Later errors (e.g. rare EADDRINUSE races) shouldn't crash the app:
            server.on('error', (error) => console.warn('UI server error:', error));
            resolve();
        });
    });

    console.log(`Serving local UI from ${root} at http://127.0.0.1:${port}`);
    return `http://127.0.0.1:${port}`;
}

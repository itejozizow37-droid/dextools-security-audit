import puppeteer from 'puppeteer';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const extPath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'phantom-ext');

const browser = await puppeteer.launch({
  headless: false,
  userDataDir: path.join(path.dirname(fileURLToPath(import.meta.url)), 'phantom-profile'),
  defaultViewport: { width: 1280, height: 800 },
  args: [
    `--disable-extensions-except=${extPath}`,
    `--load-extension=${extPath}`,
    '--no-sandbox',
    '--no-first-run',
  ],
});

console.log(`Browser endpoint: ${browser.wsEndpoint()}`);

const pages = await browser.pages();
console.log(`Pages: ${pages.length}`);

for (const p of pages) {
  p.on('console', msg => console.log(`[${p.url()}] ${msg.text().slice(0,200)}`));
}

await new Promise(() => {});

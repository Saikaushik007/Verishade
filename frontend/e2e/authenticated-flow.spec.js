import { Buffer } from 'node:buffer';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { expect, test } from '@playwright/test';

function createDeterministicPng(width = 24, height = 24) {
  const chunk = (type, data) => {
    const typeBuf = Buffer.from(type, 'ascii');
    const crcInput = Buffer.concat([typeBuf, data]);
    const crc = zlib.crc32(crcInput) >>> 0;
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(data.length, 0);
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE(crc, 0);
    return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
  };

  const rows = [];
  for (let y = 0; y < height; y += 1) {
    const row = Buffer.alloc(1 + width * 3);
    row[0] = 0;
    for (let x = 0; x < width; x += 1) {
      const offset = 1 + x * 3;
      row[offset] = (x * 10) % 255;
      row[offset + 1] = (y * 10) % 255;
      row[offset + 2] = 140;
    }
    rows.push(row);
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(Buffer.concat(rows))),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

test.describe('VeriShade Authenticated Browser E2E Journey', () => {
  test('registers ephemeral user, persists session across reload, creates case, runs async worker scan, verifies evidence, and logs out', async ({ page }) => {
    const suffix = crypto.randomUUID().slice(0, 10);
    const email = `e2e-browser-${suffix}@verishade.test`;
    const password = `StrongBrowserE2E!${suffix}`;
    const caseTitle = `E2E Case ${suffix}`;

    // 1. Landing page & default Sign in state (never Recovery)
    await page.goto('/');
    await expect(page.getByRole('tab', { name: 'Sign in' })).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByText(/Password recovery is currently unavailable/i)).toHaveCount(0);

    // 2. Register unique ephemeral test identity
    await page.getByRole('tab', { name: 'Create account' }).click();
    await page.getByLabel(/Full name/i).fill('Playwright E2E Investigator');
    await page.getByLabel(/Email address/i).fill(email);
    await page.getByLabel(/^Password$/i).fill(password);
    await page.getByRole('button', { name: /Create account/i }).click();

    // 3. Authenticated workspace rendering
    await expect(page.getByRole('heading', { name: /Evidence intake/i })).toBeVisible({ timeout: 20_000 });
    await expect(page.getByRole('button', { name: /Command center/i })).toHaveAttribute('aria-current', 'page');

    // 4. Page reload & HttpOnly session persistence
    await page.reload();
    await expect(page.getByRole('heading', { name: /Evidence intake/i })).toBeVisible({ timeout: 20_000 });

    // 5. Navigate to Evidence cases, create a case, and verify CaseReviewWorkspace
    await page.getByRole('button', { name: /Evidence cases/i }).click();
    await expect(page.getByRole('heading', { name: /Evidence cases/i })).toBeVisible();
    await page.getByLabel(/Case title/i).fill(caseTitle);
    await page.getByRole('button', { name: /Create investigation case/i }).click();

    await expect(page.getByRole('heading', { name: caseTitle })).toBeVisible({ timeout: 15_000 });
    await page.getByRole('tab', { name: /Review & notes/i }).click();
    await expect(page.getByText(/Investigator Review Lifecycle & Case Notes/i)).toBeVisible({ timeout: 15_000 });

    // 6. Return to Command center and upload deterministic PNG fixture via durable async queue
    await page.getByRole('button', { name: /Command center/i }).click();
    const pngBuffer = createDeterministicPng();
    await page.locator('input[type="file"]').setInputFiles({
      name: 'e2e_browser_sample.png',
      mimeType: 'image/png',
      buffer: pngBuffer,
    });
    await expect(page.getByText('e2e_browser_sample.png')).toBeVisible();
    await page.getByRole('button', { name: /Queue background job/i }).click();

    // 7. Wait for real worker completion and open the investigation result
    const jobRow = page.locator('.job-row', { hasText: 'e2e_browser_sample.png' }).first();
    await expect(jobRow).toBeVisible({ timeout: 15_000 });
    const openResultBtn = jobRow.getByRole('button', { name: /Open result/i });
    await expect(openResultBtn).toBeVisible({ timeout: 60_000 });
    await openResultBtn.click();

    // 8. Verify forensic evidence & epistemic disclosures in ResultsView
    await expect(page.getByRole('heading', { name: /Evidence brief/i })).toBeVisible({ timeout: 15_000 });
    await expect(page.getByText('uncalibrated_indicator')).toBeVisible();
    await expect(page.getByText(/Authoritative SHA-256 \(Original\)/i)).toBeVisible();
    await expect(page.locator('#inv-metrics').getByText(/No embedded credentials/i)).toBeVisible();
    await expect(page.locator('#inv-provenance').getByText(/No embedded credentials/i)).toBeVisible();

    // 8b. Promote completed scan into the created case directly from ResultsView
    await page.getByLabel(/Target case/i).selectOption({ label: caseTitle });
    await page.getByRole('button', { name: /Assign to case/i }).click();
    await expect(page.getByTestId('assigned-case-badge')).toHaveText(caseTitle, { timeout: 15_000 });

    // 9. Logout & verify protected workspace is inaccessible after reload
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(page.getByText(/Signed out of VeriShade workspace/i)).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Sign in' })).toHaveAttribute('aria-selected', 'true');

    await page.reload();
    await expect(page.getByRole('tab', { name: 'Sign in' })).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByRole('heading', { name: /Evidence intake/i })).toHaveCount(0);
  });
});

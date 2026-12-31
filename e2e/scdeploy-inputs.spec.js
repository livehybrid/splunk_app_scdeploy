/*
 * Inputs page of splunk_app_scdeploy (the Expired Token Remover), driven in a
 * browser on a real Splunk. Each step is read back from splunkd's raw
 * configs/conf-inputs endpoint, which the page and the app's handler never read.
 * The input has a day's min expiry and interval, so its
 * one run at creation removes nothing the other tests rely on.
 */
const path = require('path');
const { test, expect } = require('@playwright/test');
const ucc = require('./ucc/ucc-helpers');

const GC = ucc.loadGlobalConfig(path.join(__dirname, '..'));
const APP = GC.meta.name;
const ROOT = GC.meta.restRoot.toLowerCase();
const PAGE_TITLE = GC.pages.inputs.title;
const SCHEME = 'token_cleaner';

// Visible label -> inputs.conf key, written out here.
const FIELDS = { name: 'Name', min_expiry: 'Min expiry seconds', interval: 'Interval', limit: 'Limit' };

let rest;
test.beforeAll(async () => { rest = await ucc.restClient(); });
test.afterAll(async () => rest.dispose());
test.beforeEach(async ({ page }) => ucc.login(page));

test('Inputs page loads and offers to create an input without app errors', async ({ page }) => {
    const errs = ucc.watchAppErrors(page, APP);
    await ucc.gotoUccPage(page, APP, 'inputs', PAGE_TITLE);
    await expect(page.getByRole('button', { name: 'Create New Input' })).toBeVisible();
    errs.assertNone();
});

test('Expired Token Remover: create, disable and delete, each read back from inputs.conf', async ({ page }) => {
    const errs = ucc.watchAppErrors(page, APP);
    const name = `e2e_cleaner_${Date.now().toString(36)}`;
    const stanza = () => rest.inputStanza(APP, SCHEME, name);
    try {
        await ucc.gotoUccPage(page, APP, 'inputs', PAGE_TITLE);
        const d = await ucc.openCreateInput(page, 'Expired Token Remover');
        // The default the page offers for Limit.
        expect(await ucc.readText(d, FIELDS.limit), 'Limit default').toBe('100');
        await ucc.fillText(d, FIELDS.name, name);
        await ucc.fillText(d, FIELDS.min_expiry, '86400');
        await ucc.fillText(d, FIELDS.interval, '86400');
        await ucc.fillText(d, FIELDS.limit, '7');
        await ucc.submitDialog(page, 'Add');
        await expect(ucc.inputRow(page, name)).toBeVisible();
        const made = await ucc.expectConf(stanza, (c) => c !== null, `[${SCHEME}://${name}] created`);
        expect({ min_expiry: made.min_expiry, interval: made.interval, limit: made.limit })
            .toEqual({ min_expiry: '86400', interval: '86400', limit: '7' });

        await ucc.toggleRow(page, name);
        await ucc.expectConf(stanza, (c) => c && ucc.isTrue(c.disabled), 'disabled after the switch');

        await ucc.rowAction(page, name, 'Delete');
        await ucc.submitDialog(page, 'Delete');
        await expect(ucc.inputRow(page, name)).toHaveCount(0);
        await ucc.expectConf(stanza, (c) => c === null, `[${SCHEME}://${name}] removed`);
        errs.assertNone();
    } finally {
        await rest.del(`/servicesNS/nobody/${APP}/${ROOT}_${SCHEME}/${name}`);
    }
});

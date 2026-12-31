/*
 * Configuration page of splunk_app_scdeploy, driven in a browser on a real
 * Splunk. What the page saves is read back from splunkd's raw configs/conf-*
 * endpoint and secrets from storage/passwords, neither of which the page or the
 * app's REST handlers read. Tokens are long dummies; nothing is sent anywhere.
 */
const path = require('path');
const { test, expect } = require('@playwright/test');
const ucc = require('./ucc/ucc-helpers');

const GC = ucc.loadGlobalConfig(path.join(__dirname, '..'));
const APP = GC.meta.name;
const ROOT = GC.meta.restRoot.toLowerCase();
const SETTINGS_CONF = `${ROOT}_settings`;
const PAGE_TITLE = GC.pages.configuration.title;

// Tab titles and visible labels written out rather than looked up in
// globalConfig.json, so a renamed or remapped field cannot move the lookup with it.
const TABS = ['Logging', 'Destination - GitLab', 'Destination - GitHub', 'Destination - AWS Secret Manager',
    'Destination - 1Password'];
const LOGGING = { loglevel: 'Log level', index: 'Index' };
const GITHUB = { name: 'Name', repo: 'GitHub Repo', secret_name: 'Secret Name', token: 'GitHub Auth Token',
    limit_role: 'Limited to role(s)' };
const ONEPASSWORD = { name: 'Name', vault: 'Vault Name', item_title: 'Item Title',
    connect_host: '1Password Connect Server URL', service_account_token: '1Password Service Account Token',
    connect_token: '1Password Connect API Token (optional)' };

const dummy = (kind) => `e2e_scdeploy_${kind}_${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`;

let rest;
let savedLogging;

test.beforeAll(async () => {
    rest = await ucc.restClient();
    savedLogging = await rest.confStanza(APP, SETTINGS_CONF, 'logging');
});

test.afterAll(async () => {
    await rest.setConf(APP, SETTINGS_CONF, 'logging', { loglevel: (savedLogging && savedLogging.loglevel) || 'INFO' });
    await rest.dispose();
});

test.beforeEach(async ({ page }) => {
    await ucc.login(page);
});

test('Configuration page loads every tab and its controls without app errors', async ({ page }) => {
    const errs = ucc.watchAppErrors(page, APP);
    await ucc.gotoUccPage(page, APP, 'configuration', PAGE_TITLE);
    await expect(page.getByRole('tab')).toHaveCount(TABS.length);
    for (const t of TABS) {
        await ucc.openTab(page, t);
        if (t === 'Logging') {
            for (const label of Object.values(LOGGING)) await expect(ucc.controlGroup(page, label)).toBeVisible();
        } else {
            await expect(page.getByRole('button', { name: 'Add', exact: true })).toBeVisible();
        }
    }
    errs.assertNone();
});

test('Logging tab shows the stored level, saves a new one and it survives a reload', async ({ page }) => {
    const stored = (savedLogging && savedLogging.loglevel) || 'INFO';
    const target = stored === 'DEBUG' ? 'WARNING' : 'DEBUG';
    await ucc.gotoUccPage(page, APP, 'configuration', PAGE_TITLE);
    await ucc.openTab(page, 'Logging');
    await expect(ucc.controlGroup(page, LOGGING.loglevel)).toContainText(stored);
    await ucc.selectOption(page, page, LOGGING.loglevel, target);
    expect(await ucc.saveConfigTab(page)).toBe(200);
    await ucc.expectConf(() => rest.confStanza(APP, SETTINGS_CONF, 'logging'),
        (c) => c && c.loglevel === target, `[logging] loglevel=${target} after Save`);
    await page.reload();
    await ucc.openTab(page, 'Logging');
    await expect(ucc.controlGroup(page, LOGGING.loglevel)).toContainText(target);
});

test('GitHub destination: add, edit and delete; the token never comes back and lives in storage/passwords',
    async ({ page }) => {
        const errs = ucc.watchAppErrors(page, APP);
        const conf = `${ROOT}_dest_github`;
        const name = `e2e_gh_${Date.now().toString(36)}`;
        const secret = dummy('github_token');
        const check = { app: APP, conf, stanza: name, field: 'token', secret,
            handlerPath: `/servicesNS/nobody/${APP}/${ROOT}_dest_github/${name}` };
        const stanza = () => rest.confStanza(APP, conf, name);
        try {
            await ucc.gotoUccPage(page, APP, 'configuration', PAGE_TITLE);
            await ucc.openTab(page, 'Destination - GitHub');
            await page.getByRole('button', { name: 'Add', exact: true }).click();
            const d = ucc.dialog(page);
            await expect(d).toBeVisible();
            await expect(ucc.controlGroup(d, GITHUB.limit_role)).toBeVisible();
            await ucc.fillText(d, GITHUB.name, name);
            await ucc.fillText(d, GITHUB.repo, 'example-org/e2e-repo');
            await ucc.fillText(d, GITHUB.secret_name, 'SPLUNK_E2E_TOKEN');
            await ucc.fillText(d, GITHUB.token, secret);
            await ucc.submitDialog(page, 'Add');
            await expect(ucc.inputRow(page, name)).toBeVisible();

            const made = await ucc.expectConf(stanza, (c) => c !== null, `[${name}] created`);
            expect(made.repo, 'repo').toBe('example-org/e2e-repo');
            expect(made.secret_name, 'secret_name').toBe('SPLUNK_E2E_TOKEN');
            // The role limit the page offers by default is what gets saved.
            expect(made.limit_role, 'limit_role').toBe('sc_admin');
            await ucc.expectSecretNotEchoed(page, rest, check);

            await page.reload();
            await ucc.openTab(page, 'Destination - GitHub');
            await expect(ucc.inputRow(page, name)).toBeVisible();
            expect.soft(await ucc.domHolds(page, secret), 'token in the DOM after reload').toBe(false);

            await ucc.rowAction(page, name, 'Edit');
            const e = ucc.dialog(page);
            await expect(e).toBeVisible();
            expect(await ucc.readText(e, GITHUB.repo), 'edit shows repo').toBe('example-org/e2e-repo');
            expect.soft(await ucc.domHolds(page, secret), 'token in the edit dialog').toBe(false);
            await ucc.fillText(e, GITHUB.repo, 'example-org/e2e-repo-2');
            await ucc.submitDialog(page, 'Update');
            await ucc.expectConf(stanza, (c) => c && c.repo === 'example-org/e2e-repo-2', 'edited repo saved');
            // The token survives an edit that did not touch it.
            await ucc.expectSecretNotEchoed(page, rest, check);

            await ucc.rowAction(page, name, 'Delete');
            await ucc.submitDialog(page, 'Delete');
            await expect(ucc.inputRow(page, name)).toHaveCount(0);
            await ucc.expectConf(stanza, (c) => c === null, `[${name}] removed`);
            await ucc.expectSecretGone(rest, { app: APP, conf, stanza: name });
            errs.assertNone();
        } finally {
            await rest.del(`/servicesNS/nobody/${APP}/${ROOT}_dest_github/${name}`);
        }
    });

test('1Password destination: both tokens are stored encrypted and neither is echoed', async ({ page }) => {
    const errs = ucc.watchAppErrors(page, APP);
    const conf = `${ROOT}_dest_1password`;
    const name = `e2e_op_${Date.now().toString(36)}`;
    const sa = dummy('op_service_account');
    const ct = dummy('op_connect');
    const base = { app: APP, conf, stanza: name, handlerPath: `/servicesNS/nobody/${APP}/${ROOT}_dest_1password/${name}` };
    try {
        await ucc.gotoUccPage(page, APP, 'configuration', PAGE_TITLE);
        await ucc.openTab(page, 'Destination - 1Password');
        await page.getByRole('button', { name: 'Add', exact: true }).click();
        const d = ucc.dialog(page);
        await expect(d).toBeVisible();
        await ucc.fillText(d, ONEPASSWORD.name, name);
        await ucc.fillText(d, ONEPASSWORD.vault, 'e2e-vault');
        await ucc.fillText(d, ONEPASSWORD.item_title, 'e2e-item');
        await ucc.fillText(d, ONEPASSWORD.connect_host, 'http://connect.e2e.invalid:8080');
        await ucc.fillText(d, ONEPASSWORD.service_account_token, sa);
        await ucc.fillText(d, ONEPASSWORD.connect_token, ct);
        await ucc.submitDialog(page, 'Add');
        await expect(ucc.inputRow(page, name)).toBeVisible();

        const made = await ucc.expectConf(() => rest.confStanza(APP, conf, name), (c) => c !== null, `[${name}] created`);
        expect(made.vault, 'vault').toBe('e2e-vault');
        expect(made.connect_host, 'connect_host').toBe('http://connect.e2e.invalid:8080');
        await ucc.expectSecretNotEchoed(page, rest, { ...base, field: 'service_account_token', secret: sa });
        await ucc.expectSecretNotEchoed(page, rest, { ...base, field: 'connect_token', secret: ct, dom: false });

        await page.reload();
        await ucc.openTab(page, 'Destination - 1Password');
        await expect(ucc.inputRow(page, name)).toBeVisible();
        await ucc.rowAction(page, name, 'Edit');
        await expect(ucc.dialog(page)).toBeVisible();
        expect.soft(await ucc.domHolds(page, sa), 'service account token in the edit dialog').toBe(false);
        expect.soft(await ucc.domHolds(page, ct), 'connect token in the edit dialog').toBe(false);
        await ucc.dialog(page).getByRole('button', { name: 'Cancel', exact: true }).click();
        errs.assertNone();
    } finally {
        await rest.del(`/servicesNS/nobody/${APP}/${ROOT}_dest_1password/${name}`);
    }
});

"""FG Shield – Browser-Tests mit echtem Chrome und virtuellem WebAuthn-Authenticator (Playwright)."""
import asyncio, base64, hashlib, hmac, os, re, shlex, struct, subprocess, time
from playwright.async_api import async_playwright
B = os.environ.get('WP_URL', 'http://localhost:8088').rstrip('/'); SEC = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
CHROME = os.environ.get('CHROME', '/usr/bin/google-chrome')
SHOTS = os.environ.get('SHOTS', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'screenshots'))
os.makedirs(SHOTS, exist_ok=True)
WPCLI = shlex.split(os.environ.get('WPCLI', 'php ' + os.path.join(os.path.dirname(os.path.abspath(__file__)), 'wpcli.php')))
def cli(code): return subprocess.run(WPCLI + [code], capture_output=True, text=True).stdout
cli('''global $wpdb; foreach (array("counters","blocks") as $t) $wpdb->query("DELETE FROM {$wpdb->prefix}fgs_$t");
$u = get_user_by("login","freddy"); $wpdb->delete($wpdb->prefix."fgs_passkeys", array("user_id"=>$u->ID));
update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP, FGShield\\Crypto::encrypt("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")); update_user_meta($u->ID, FGShield\\Two_Factor::META_TOTP_LAST, 0);
$m = get_user_by("login","micha"); FGShield\\Two_Factor::reset_user($m->ID); update_user_meta($m->ID, "fgs_tfa_grace_until", time() + 2 * DAY_IN_SECONDS);''')
def totp(off=0):
    key = base64.b32decode(SEC); step = int(time.time() // 30) + off
    h = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest(); o = h[-1] & 15
    return '%06d' % ((struct.unpack('>I', h[o:o+4])[0] & 0x7fffffff) % 1000000)
fails = 0
def check(c, l):
    global fails; print(('  ok   ' if c else '  FAIL ') + l); fails += (not c)

async def main():
    async with async_playwright() as p:
        br = await p.chromium.launch(executable_path=CHROME, args=['--no-sandbox'])
        ctx = await br.new_context(viewport={'width': 1280, 'height': 900}, locale='de-DE')
        page = await ctx.new_page()
        errors = []
        page.on('pageerror', lambda e: errors.append(str(e)))
        page.on('dialog', lambda d: asyncio.ensure_future(d.accept('MacBook Freddy') if d.type == 'prompt' else d.accept()))
        cdp = await ctx.new_cdp_session(page)
        await cdp.send('WebAuthn.enable')
        auth = await cdp.send('WebAuthn.addVirtualAuthenticator', {'options': {'protocol': 'ctap2', 'transport': 'internal', 'hasResidentKey': True, 'hasUserVerification': True, 'isUserVerified': True, 'automaticPresenceSimulation': True}})

        await page.goto(B + '/wp-login.php')
        await page.screenshot(path=SHOTS + '/1-login.png')
        check(await page.locator('[data-fgs-passkey-login]').is_visible(), 'Passkey-Button auf der Login-Seite sichtbar')
        await page.fill('#user_login', 'freddy'); await page.fill('#user_pass', 'Test-Passwort-2026!')
        await page.click('#wp-submit'); await page.wait_for_load_state()
        check('action=fgs_2fa' in page.url, 'Browser landet nach Passwort im 2FA-Schritt')
        await page.screenshot(path=SHOTS + '/2-2fa.png')
        await page.fill('#fgs_code', totp(1)); await page.click('#loginform button[type=submit]'); await page.wait_for_load_state()
        check('/wp-admin' in page.url, 'TOTP im Browser → Dashboard')

        await page.goto(B + '/wp-admin/admin.php?page=fg-shield'); await page.screenshot(path=SHOTS + '/3-dashboard.png', full_page=True)
        await page.goto(B + '/wp-admin/admin.php?page=fg-shield&tab=htaccess'); await page.screenshot(path=SHOTS + '/4-htaccess.png', full_page=True)

        await page.goto(B + '/wp-admin/profile.php#fgs-security')
        await page.fill('#fgs-confirm-password', 'Test-Passwort-2026!')
        await page.click('[data-fgs-passkey-add]')
        await page.wait_for_function("document.querySelector('#fgs-passkey-rows').innerText.includes('MacBook Freddy')", timeout=15000)
        check(True, 'Passkey im Browser registriert (virtueller Authenticator, echtes passkeys.js)')
        await page.locator('#fgs-security').scroll_into_view_if_needed()
        await page.screenshot(path=SHOTS + '/5-profil-passkey.png', full_page=True)

        await ctx.clear_cookies()
        await page.goto(B + '/wp-login.php')
        await page.click('[data-fgs-passkey-login]')
        await page.wait_for_url(re.compile(r'.*/wp-admin/.*'), timeout=15000)
        check('/wp-admin' in page.url, 'Passwortlose Anmeldung im Browser per Passkey')

        # Passkey als 2. Faktor
        await ctx.clear_cookies()
        await page.goto(B + '/wp-login.php')
        await page.fill('#user_login', 'freddy'); await page.fill('#user_pass', 'Test-Passwort-2026!')
        await page.click('#wp-submit'); await page.wait_for_load_state()
        await page.click('[data-fgs-passkey-2fa]')
        await page.wait_for_url(re.compile(r'.*/wp-admin/.*'), timeout=15000)
        check('/wp-admin' in page.url, 'Passkey als zweiter Faktor im Browser')

        # TOTP-Einrichtung mit QR (micha)
        ctx2 = await br.new_context(viewport={'width': 1280, 'height': 900}, locale='de-DE'); p2 = await ctx2.new_page()
        p2.on('pageerror', lambda e: errors.append(str(e)))
        await p2.goto(B + '/wp-login.php'); await p2.fill('#user_login', 'micha'); await p2.fill('#user_pass', 'Royals-Test-Pass-99!')
        await p2.click('#wp-submit'); await p2.wait_for_load_state()
        await p2.goto(B + '/wp-admin/profile.php#fgs-security')
        await p2.fill('#fgs-confirm-password', 'Royals-Test-Pass-99!')
        await p2.click('[data-fgs-action="totp_begin"]')
        await p2.wait_for_selector('.fgs-qr svg')
        await p2.locator('.fgs-totp-setup').scroll_into_view_if_needed()
        await p2.screenshot(path=SHOTS + '/6-totp-setup.png')
        await p2.locator('.fgs-qr').screenshot(path=SHOTS + '/qr.png')
        secret = (await p2.inner_text('.fgs-secret')).replace(' ', '')
        print('SECRET=' + secret)
        check(not errors, 'Keine JavaScript-Fehler' + ('' if not errors else ': ' + '; '.join(errors)))
        await br.close()
asyncio.run(main())
print('Alle Browser-Tests bestanden' if not fails else f'{fails} FEHLER')
raise SystemExit(1 if fails else 0)

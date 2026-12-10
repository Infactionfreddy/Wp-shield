/*!
 * FG Shield – Profilbereich (TOTP, E-Mail-Code, Backup-Codes, Passkey-Verwaltung).
 */
(function () {
	'use strict';
	var box = document.getElementById('fgs-profile');
	if (!box) { return; }
	var nonce = box.getAttribute('data-nonce');
	var userId = box.getAttribute('data-user');
	var msg = box.querySelector('.fgs-profile-msg');
	var post = window.FGSPasskeys.post;

	function password() { return (document.getElementById('fgs-confirm-password') || {}).value || ''; }
	function say(text, err) { msg.textContent = text || ''; msg.classList.toggle('fgs-error', !!err); if (text) { msg.scrollIntoView({ block: 'nearest' }); } }
	function call(action, extra) {
		var data = { nonce: nonce, user_id: userId, password: password() };
		Object.keys(extra || {}).forEach(function (k) { data[k] = extra[k]; });
		return post(action, data).then(function (res) {
			if (!res.success) { throw new Error(res.data && res.data.message ? res.data.message : 'Fehler'); }
			return res.data;
		});
	}
	function reload() { window.location.hash = 'fgs-security'; window.location.reload(); }

	function showCodes(codes) {
		var el = box.querySelector('.fgs-backup-codes');
		var list = codes.map(function (c) { return '<li><code>' + c + '</code></li>'; }).join('');
		el.innerHTML = '<p><strong>Ihre neuen Backup-Codes – jetzt sicher speichern, sie werden nur einmal angezeigt:</strong></p><ol class="fgs-codes">' + list + '</ol>' +
			'<p><button type="button" class="button" data-fgs-copy>Kopieren</button> <button type="button" class="button" data-fgs-download>Als Textdatei herunterladen</button> <button type="button" class="button button-primary" data-fgs-done>Gespeichert</button></p>';
		el.hidden = false;
		var text = 'Backup-Codes für ' + window.location.hostname + '\n\n' + codes.join('\n') + '\n\nJeder Code ist nur einmal gültig.';
		el.querySelector('[data-fgs-copy]').onclick = function () { navigator.clipboard.writeText(text).then(function () { say('In die Zwischenablage kopiert.'); }); };
		el.querySelector('[data-fgs-download]').onclick = function () {
			var a = document.createElement('a');
			a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
			a.download = 'backup-codes-' + window.location.hostname + '.txt';
			a.click();
		};
		el.querySelector('[data-fgs-done]').onclick = reload;
		el.scrollIntoView({ block: 'center' });
	}

	var handlers = {
		totp_begin: function (btn) {
			return call('fgs_totp_begin').then(function (d) {
				var wrap = box.querySelector('.fgs-totp-setup');
				wrap.querySelector('.fgs-qr').innerHTML = window.FGSQR.svg(d.uri, 220);
				wrap.querySelector('.fgs-secret').textContent = d.secret;
				wrap.hidden = false;
				btn.hidden = true;
				wrap.querySelector('.fgs-totp-code').focus();
				say('');
			});
		},
		totp_confirm: function () {
			var code = box.querySelector('.fgs-totp-code').value;
			return call('fgs_totp_confirm', { code: code }).then(function (d) {
				say('Authenticator-App ist aktiv.');
				if (d.codes && d.codes.length) { showCodes(d.codes); } else { reload(); }
			});
		},
		totp_disable: function () {
			if (!window.confirm('Authenticator-App wirklich entfernen?')) { return Promise.resolve(); }
			return call('fgs_totp_disable').then(reload);
		},
		email_toggle: function (btn) {
			var enable = btn.getAttribute('data-enable');
			function done(d) { if (d.codes && d.codes.length) { showCodes(d.codes); } else { reload(); } }
			function ask(text) {
				var code = window.prompt(text + '\n\nBitte den 6-stelligen Code eingeben:');
				if (!code) { return Promise.resolve(); }
				return call('fgs_email_toggle', { enable: '1', code: code }).then(done, function (err) { return ask(err.message); });
			}
			return call('fgs_email_toggle', { enable: enable }).then(function (d) {
				if (d.need_code) { say(d.message); return ask(d.message); }
				done(d);
			});
		},
		backup_generate: function () {
			if (!window.confirm('Neue Backup-Codes erzeugen? Alle bisherigen Codes werden ungültig.')) { return Promise.resolve(); }
			return call('fgs_backup_generate').then(function (d) { showCodes(d.codes); });
		},
		passkey_only: function (btn) {
			var enable = btn.getAttribute('data-enable') === '1';
			if (enable && !window.confirm('Danach funktioniert die Anmeldung mit Passwort für Ihr Konto nicht mehr. Funktionieren wirklich beide Passkeys auf Ihren Geräten?')) { return Promise.resolve(); }
			return call('fgs_passkey_only', { enable: enable ? '1' : '' }).then(reload);
		},
		trust_revoke: function () { return call('fgs_trust_revoke').then(reload); },
		tfa_reset: function () {
			if (!window.confirm('Alle Zwei-Faktor-Methoden und Passkeys dieses Benutzers löschen?')) { return Promise.resolve(); }
			return call('fgs_tfa_reset').then(reload);
		}
	};

	box.addEventListener('click', function (e) {
		var btn = e.target.closest('[data-fgs-action]');
		if (btn && handlers[btn.getAttribute('data-fgs-action')]) {
			e.preventDefault();
			btn.disabled = true;
			handlers[btn.getAttribute('data-fgs-action')](btn).catch(function (err) { say(err.message, true); }).then(function () { btn.disabled = false; });
			return;
		}
		var del = e.target.closest('[data-fgs-pk-delete]');
		if (del) {
			e.preventDefault();
			if (!window.confirm('Diesen Passkey entfernen?')) { return; }
			call('fgs_pk_delete', { id: del.getAttribute('data-fgs-pk-delete') }).then(function (d) {
				document.getElementById('fgs-passkey-rows').innerHTML = d.html;
				say('Passkey entfernt.');
			}).catch(function (err) { say(err.message, true); });
			return;
		}
		var ren = e.target.closest('[data-fgs-pk-rename]');
		if (ren) {
			e.preventDefault();
			var name = window.prompt('Neuer Name:');
			if (!name) { return; }
			call('fgs_pk_rename', { id: ren.getAttribute('data-fgs-pk-rename'), name: name }).then(function (d) {
				document.getElementById('fgs-passkey-rows').innerHTML = d.html;
			}).catch(function (err) { say(err.message, true); });
		}
	});

	// Enter im Code-Feld bestätigt (verhindert Absenden des Profilformulars).
	var codeInput = box.querySelector('.fgs-totp-code');
	if (codeInput) {
		codeInput.addEventListener('keydown', function (e) {
			if (e.key === 'Enter') { e.preventDefault(); box.querySelector('[data-fgs-action="totp_confirm"]').click(); }
		});
	}
	var pw = document.getElementById('fgs-confirm-password');
	if (pw) { pw.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); } }); }

	if (/fgs_setup=1/.test(window.location.search)) { box.scrollIntoView({ block: 'start' }); }
})();

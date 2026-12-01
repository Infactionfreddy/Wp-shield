/*!
 * FG Shield – Passkeys (WebAuthn) für Login, 2FA und Profil.
 */
(function () {
	'use strict';

	var cfg = window.FGS_PK || {};
	cfg.ajax = cfg.ajax || (window.ajaxurl || '/wp-admin/admin-ajax.php');

	function b64uToBuf(s) {
		s = String(s).replace(/-/g, '+').replace(/_/g, '/');
		while (s.length % 4) { s += '='; }
		var bin = atob(s), buf = new Uint8Array(bin.length);
		for (var i = 0; i < bin.length; i++) { buf[i] = bin.charCodeAt(i); }
		return buf.buffer;
	}

	function bufToB64u(buf) {
		var bytes = new Uint8Array(buf), bin = '';
		for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
		return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
	}

	function supported() {
		return !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.create);
	}

	function toGetOptions(o) {
		var opts = {
			challenge: b64uToBuf(o.challenge),
			rpId: o.rpId,
			timeout: o.timeout,
			userVerification: o.userVerification
		};
		if (o.allowCredentials && o.allowCredentials.length) {
			opts.allowCredentials = o.allowCredentials.map(function (c) {
				var d = { type: 'public-key', id: b64uToBuf(c.id) };
				if (c.transports && c.transports.length) { d.transports = c.transports; }
				return d;
			});
		}
		return { publicKey: opts };
	}

	function toCreateOptions(o) {
		return {
			publicKey: {
				challenge: b64uToBuf(o.challenge),
				rp: o.rp,
				user: { id: b64uToBuf(o.user.id), name: o.user.name, displayName: o.user.displayName },
				pubKeyCredParams: o.pubKeyCredParams,
				timeout: o.timeout,
				attestation: o.attestation,
				authenticatorSelection: o.authenticatorSelection,
				excludeCredentials: (o.excludeCredentials || []).map(function (c) {
					var d = { type: 'public-key', id: b64uToBuf(c.id) };
					if (c.transports && c.transports.length) { d.transports = c.transports; }
					return d;
				})
			}
		};
	}

	function assertionJSON(cred) {
		var r = cred.response;
		return JSON.stringify({
			id: cred.id,
			rawId: bufToB64u(cred.rawId),
			type: cred.type,
			response: {
				clientDataJSON: bufToB64u(r.clientDataJSON),
				authenticatorData: bufToB64u(r.authenticatorData),
				signature: bufToB64u(r.signature),
				userHandle: r.userHandle ? bufToB64u(r.userHandle) : null
			}
		});
	}

	function registrationJSON(cred) {
		var r = cred.response;
		return JSON.stringify({
			id: cred.id,
			rawId: bufToB64u(cred.rawId),
			type: cred.type,
			authenticatorAttachment: cred.authenticatorAttachment || null,
			response: {
				clientDataJSON: bufToB64u(r.clientDataJSON),
				attestationObject: bufToB64u(r.attestationObject),
				transports: typeof r.getTransports === 'function' ? r.getTransports() : []
			}
		});
	}

	function post(action, data) {
		var body = new URLSearchParams();
		body.append('action', action);
		Object.keys(data || {}).forEach(function (k) { body.append(k, data[k]); });
		return fetch(cfg.ajax, { method: 'POST', credentials: 'same-origin', body: body })
			.then(function (r) { return r.json().catch(function () { return { success: false, data: { message: 'Serverfehler (' + r.status + ')' } }; }); });
	}

	function errorText(e) {
		if (e && (e.name === 'NotAllowedError' || e.name === 'AbortError')) { return cfg.cancelled || 'Vorgang abgebrochen.'; }
		if (e && e.name === 'InvalidStateError') { return 'Dieser Passkey ist bereits registriert.'; }
		return (e && e.message) ? e.message : 'Unbekannter Fehler.';
	}

	function status(el, text, isError) {
		if (!el) { return; }
		el.textContent = text || '';
		el.classList.toggle('fgs-error', !!isError);
	}

	// 2FA-Schritt: Passkey als zweiter Faktor.
	function init2fa(btn) {
		var form = btn.closest('form');
		var st = form.querySelector('.fgs-passkey-status');
		if (!supported()) { status(st, cfg.supported || 'Ihr Browser unterstützt keine Passkeys.', true); btn.disabled = true; return; }
		btn.addEventListener('click', function () {
			var opts;
			try { opts = JSON.parse(btn.getAttribute('data-fgs-passkey-2fa')); } catch (e) { return; }
			btn.disabled = true;
			status(st, cfg.working || 'Bitte bestätigen Sie mit Ihrem Gerät …');
			navigator.credentials.get(toGetOptions(opts)).then(function (cred) {
				form.querySelector('[name="fgs_passkey_response"]').value = assertionJSON(cred);
				var trust = document.querySelector('#loginform [name="fgs_trust"]');
				var hidden = form.querySelector('[name="fgs_trust"]');
				if (trust && hidden) { hidden.value = trust.checked ? '1' : ''; }
				form.submit();
			}).catch(function (e) {
				btn.disabled = false;
				status(st, errorText(e), true);
			});
		});
	}

	// Passwortlose Anmeldung (wp-login.php, WooCommerce).
	function initLogin(btn) {
		var wrap = btn.closest('.fgs-passkey-login-wrap');
		// wp-login.php: Button unter „Anmelden“ statt zwischen Passwort und Absenden.
		var submit = wrap && wrap.parentNode ? wrap.parentNode.querySelector('#loginform > p.submit') : null;
		if (submit) { submit.parentNode.insertBefore(wrap, submit.nextSibling); }
		var st = wrap ? wrap.querySelector('.fgs-passkey-status') : null;
		if (!supported()) { if (wrap) { wrap.style.display = 'none'; } return; }
		btn.addEventListener('click', function () {
			btn.disabled = true;
			status(st, cfg.working || 'Bitte bestätigen Sie mit Ihrem Gerät …');
			var form = btn.closest('form');
			var redirect = form ? (form.querySelector('[name="redirect_to"], [name="redirect"]') || {}).value : '';
			var remember = form ? form.querySelector('[name="rememberme"]') : null;
			post('fgs_pk_login_options', {}).then(function (res) {
				if (!res.success) { throw new Error(res.data && res.data.message ? res.data.message : 'Fehler'); }
				return navigator.credentials.get(toGetOptions(res.data.options)).then(function (cred) {
					return post('fgs_pk_login_verify', {
						id: res.data.id,
						credential: assertionJSON(cred),
						redirect_to: redirect || '',
						remember: remember && remember.checked ? '1' : ''
					});
				});
			}).then(function (res) {
				if (!res.success) { throw new Error(res.data && res.data.message ? res.data.message : 'Anmeldung fehlgeschlagen.'); }
				status(st, 'Angemeldet – Weiterleitung …');
				window.location.href = res.data.redirect;
			}).catch(function (e) {
				btn.disabled = false;
				status(st, errorText(e), true);
			});
		});
	}

	// Profil: Passkey hinzufügen.
	function initProfile(btn) {
		var box = document.getElementById('fgs-passkeys');
		var st = box ? box.querySelector('.fgs-passkey-status') : null;
		if (!supported()) { btn.disabled = true; status(st, cfg.supported || 'Ihr Browser unterstützt keine Passkeys.', true); return; }
		btn.addEventListener('click', function () {
			var nonce = btn.getAttribute('data-nonce');
			btn.disabled = true;
			status(st, cfg.working || 'Bitte bestätigen Sie mit Ihrem Gerät …');
			post('fgs_pk_reg_options', { nonce: nonce, password: (document.getElementById('fgs-confirm-password') || {}).value || '' }).then(function (res) {
				if (!res.success) { throw new Error(res.data.message); }
				return navigator.credentials.create(toCreateOptions(res.data));
			}).then(function (cred) {
				var guess = /iPhone|iPad/.test(navigator.userAgent) ? 'iPhone/iPad' : /Mac/.test(navigator.userAgent) ? 'Mac' : /Android/.test(navigator.userAgent) ? 'Android' : /Windows/.test(navigator.userAgent) ? 'Windows Hello' : 'Passkey';
				var name = window.prompt('Name für diesen Passkey (z. B. „iPhone Micha“):', guess) || guess;
				return post('fgs_pk_reg_verify', { nonce: nonce, credential: registrationJSON(cred), name: name });
			}).then(function (res) {
				if (!res.success) { throw new Error(res.data.message); }
				var tbody = document.getElementById('fgs-passkey-rows');
				if (tbody) { tbody.innerHTML = res.data.html; }
				status(st, 'Passkey gespeichert.');
				document.dispatchEvent(new CustomEvent('fgs:changed'));
			}).catch(function (e) {
				status(st, errorText(e), true);
			}).then(function () { btn.disabled = false; });
		});
	}

	window.FGSPasskeys = { post: post };

	function ready(fn) { if (document.readyState !== 'loading') { fn(); } else { document.addEventListener('DOMContentLoaded', fn); } }
	ready(function () {
		Array.prototype.forEach.call(document.querySelectorAll('[data-fgs-passkey-2fa]'), init2fa);
		Array.prototype.forEach.call(document.querySelectorAll('[data-fgs-passkey-login]'), initLogin);
		Array.prototype.forEach.call(document.querySelectorAll('[data-fgs-passkey-add]'), initProfile);
	});
})();

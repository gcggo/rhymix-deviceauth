(function () {
	'use strict';

	document.addEventListener('DOMContentLoaded', function () {
		if (!window.Rhymix || typeof window.Rhymix.ajax !== 'function') return;

		var metaFlag = document.querySelector('meta[name="da-status-url"]');
		var statusUrl = metaFlag ? metaFlag.getAttribute('content') : '';

		var stack = null;
		var dismissed = {};
		var renderedIds = '';
		var tabId = 'tab_' + Math.random().toString(36).slice(2) + '_' + Date.now();
		var LEADER_KEY = 'rx_da_leader_v1';
		var STATE_KEY = 'rx_da_state_v1';
		var POLL_MS = 10000;
		var LEADER_TTL_MS = 18000;

		var channel = (typeof BroadcastChannel !== 'undefined') ? new BroadcastChannel('rx_deviceauth_sync') : null;

		function escHtml(s) {
			return String(s == null ? '' : s)
				.replace(/&/g, '&amp;')
				.replace(/</g, '&lt;')
				.replace(/>/g, '&gt;')
				.replace(/"/g, '&quot;');
		}

		function broadcast(msg) {
			if (channel) {
				try { channel.postMessage(msg); } catch (e) {}
			}
			try {
				localStorage.setItem(STATE_KEY, JSON.stringify({ t: Date.now(), msg: msg }));
			} catch (e) {}
		}

		function claimLeadership() {
			if (document.hidden) return false;
			var now = Date.now();
			try {
				var raw = localStorage.getItem(LEADER_KEY);
				if (raw) {
					var cur = JSON.parse(raw);
					if (cur && cur.id !== tabId && (now - cur.ts) < LEADER_TTL_MS) {
						return false;
					}
				}
				localStorage.setItem(LEADER_KEY, JSON.stringify({ id: tabId, ts: now }));
				return true;
			} catch (e) {
				return true;
			}
		}

		function releaseLeadership() {
			try {
				var raw = localStorage.getItem(LEADER_KEY);
				if (raw) {
					var cur = JSON.parse(raw);
					if (cur && cur.id === tabId) {
						localStorage.removeItem(LEADER_KEY);
					}
				}
			} catch (e) {}
		}

		function ensureStack() {
			if (!stack) {
				stack = document.createElement('div');
				stack.className = 'da-float-stack';
				stack.id = 'daFloatStack';
				document.body.appendChild(stack);

				stack.addEventListener('click', function (e) {
					var approveBtn = e.target.closest('[data-da-approve]');
					if (approveBtn) {
						var srl = approveBtn.getAttribute('data-da-approve');
						var card = approveBtn.closest('.da-float-card');
						var chk = card ? card.querySelector('.da-float-remember') : null;
						var remember = (chk && !chk.checked) ? 'N' : 'Y';
						approveBtn.disabled = true;
						window.Rhymix.ajax('deviceauth.procDeviceauthApprove', {
							request_srl: srl,
							remember_device: remember
						}, function () {
							dismissed[srl] = true;
							if (card) card.remove();
							broadcast({ type: 'resolved', srl: srl });
						}, function (err) {
							approveBtn.disabled = false;
							if (err && err.message) alert(err.message);
						});
						return;
					}

					var denyBtn = e.target.closest('[data-da-deny]');
					if (denyBtn) {
						var dsrl = denyBtn.getAttribute('data-da-deny');
						var dcard = denyBtn.closest('.da-float-card');
						denyBtn.disabled = true;
						window.Rhymix.ajax('deviceauth.procDeviceauthDeny', {
							request_srl: dsrl
						}, function () {
							dismissed[dsrl] = true;
							if (dcard) dcard.remove();
							broadcast({ type: 'resolved', srl: dsrl });
						}, function (err) {
							denyBtn.disabled = false;
							if (err && err.message) alert(err.message);
						});
					}
				});
			}
			return stack;
		}

		function renderRequests(list) {
			var active = (list || []).filter(function (r) { return !dismissed[r.request_srl]; });
			var ids = active.map(function (r) { return r.request_srl; }).join(',');
			if (ids === renderedIds) return;
			renderedIds = ids;

			if (!active.length) {
				if (stack) stack.innerHTML = '';
				return;
			}

			var container = ensureStack();
			container.innerHTML = active.map(function (r) {
				return '<div class="da-float-card" data-req-srl="' + r.request_srl + '">'
					+ '<div class="da-float-kicker">새 기기 로그인 요청</div>'
					+ '<h4 class="da-float-title">' + escHtml(r.device_name) + '</h4>'
					+ '<div class="da-float-info">접속 IP: ' + escHtml(r.ipaddress) + '<br>요청 시각: ' + escHtml(r.regdate) + '</div>'
					+ '<div class="da-float-code"><span>확인 코드</span><strong>' + escHtml(r.verify_code) + '</strong></div>'
					+ '<label class="da-float-opt"><input type="checkbox" class="da-float-remember" checked="checked" /><span>이 기기도 신뢰 기기로 등록</span></label>'
					+ '<div class="da-float-btns">'
					+ '<button type="button" class="da-float-btn is-deny" data-da-deny="' + r.request_srl + '">거절하기</button>'
					+ '<button type="button" class="da-float-btn is-approve" data-da-approve="' + r.request_srl + '">승인하기</button>'
					+ '</div></div>';
			}).join('');
		}

		function handleRemoteMessage(msg) {
			if (!msg) return;
			if (msg.type === 'requests') {
				renderRequests(msg.requests || []);
			} else if (msg.type === 'resolved' && msg.srl) {
				dismissed[msg.srl] = true;
				if (stack) {
					var card = stack.querySelector('[data-req-srl="' + msg.srl + '"]');
					if (card) card.remove();
				}
				renderedIds = '';
			}
		}

		if (channel) {
			channel.onmessage = function (ev) { handleRemoteMessage(ev.data); };
		}
		window.addEventListener('storage', function (ev) {
			if (ev.key === STATE_KEY && ev.newValue) {
				try {
					var parsed = JSON.parse(ev.newValue);
					if (parsed && parsed.msg) handleRemoteMessage(parsed.msg);
				} catch (e) {}
			}
		});

		function fetchFullPending() {
			window.Rhymix.ajax('deviceauth.getDeviceauthPendingForMe', {}, function (ret) {
				var reqs = (ret && Array.isArray(ret.requests)) ? ret.requests : [];
				renderRequests(reqs);
				broadcast({ type: 'requests', requests: reqs });
			});
		}

		function checkOnce(force) {
			if (document.hidden) return;
			if (!force && !claimLeadership()) return;

			// Zero-PHP static flag check first!
			if (statusUrl && typeof window.fetch === 'function') {
				window.fetch(statusUrl + '?_=' + Date.now(), { cache: 'no-store' })
					.then(function (resp) {
						if (!resp.ok) throw new Error('flag missing');
						return resp.json();
					})
					.then(function (flag) {
						var nowSec = Math.floor(Date.now() / 1000);
						if (flag && Number(flag.p) > nowSec) {
							fetchFullPending();
						} else {
							renderRequests([]);
							broadcast({ type: 'requests', requests: [] });
						}
					})
					.catch(function () {
						fetchFullPending();
					});
			} else {
				fetchFullPending();
			}
		}

		checkOnce(true);
		setInterval(function () { checkOnce(false); }, POLL_MS);

		document.addEventListener('visibilitychange', function () {
			if (document.hidden) {
				releaseLeadership();
			} else {
				checkOnce(true);
			}
		});
		window.addEventListener('beforeunload', releaseLeadership);
	});
})();

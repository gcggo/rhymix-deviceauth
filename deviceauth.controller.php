<?php

class DeviceauthController extends Deviceauth
{
	public static bool $bypass_trigger = false;

	private function completeSessionLogin(int $member_srl, bool $keep_signed, bool $is_onetime): BaseObject
	{
		$member_info = MemberModel::getMemberInfoByMemberSrl($member_srl);
		if (!$member_info || empty($member_info->member_srl))
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		$m_cfg = MemberModel::getMemberConfig();
		$login_id = (!empty($m_cfg->identifiers) && !in_array('user_id', $m_cfg->identifiers) && in_array('email_address', $m_cfg->identifiers))
			? $member_info->email_address
			: ($member_info->user_id ?: $member_info->email_address);

		self::$bypass_trigger = true;
		try
		{
			$oMemberController = getController('member');
			$login_out = $oMemberController->doLogin($login_id, '', $keep_signed);
			if (!$login_out->toBool())
			{
				return $login_out;
			}
		}
		finally
		{
			self::$bypass_trigger = false;
		}

		if ($is_onetime)
		{
			if (!Rhymix\Framework\Session::isStarted())
			{
				Rhymix\Framework\Session::start(true);
			}
			$oModel = getModel('deviceauth');
			$_SESSION['rx_da_onetime_member'] = $member_srl;
			$_SESSION['rx_da_onetime_ver'] = $oModel->getStatusVersion($member_srl);
		}
		else
		{
			unset($_SESSION['rx_da_onetime_member'], $_SESSION['rx_da_onetime_ver']);
		}

		return new BaseObject();
	}

	/**
	 * Trigger: member.doLogin (after)
	 * Fires only after Rhymix has verified valid credentials.
	 */
	public function triggerAfterLogin(&$member_info)
	{
		if (self::$bypass_trigger)
		{
			return new BaseObject();
		}
		if (empty($member_info) || empty($member_info->member_srl))
		{
			return new BaseObject();
		}

		$member_srl = (int)$member_info->member_srl;
		$oModel = getModel('deviceauth');
		$devices = $oModel->getMemberDevices($member_srl);

		// 1. First-ever login for this account -> register as primary trusted device
		if (empty($devices))
		{
			$oModel->registerCurrentDevice($member_srl, true);
			return new BaseObject();
		}

		// 2. Existing trusted device -> touch last_seen and proceed normally
		$trusted = $oModel->getCurrentTrustedDevice($member_srl);
		if ($trusted)
		{
			$oModel->touchDevice((int)$trusted->device_srl);
			return new BaseObject();
		}

		// 3. Unregistered device -> immediately invalidate session & require approval from a trusted device
		$keep_signed = (Context::get('keep_signed') === 'Y');
		$return_url = (string)(Context::get('success_return_url') ?: getNotEncodedUrl(''));

		Rhymix\Framework\Session::logout();
		$oModel->createPendingRequest($member_srl, $keep_signed, $return_url);

		$pending_url = getNotEncodedUrl('', 'module', 'deviceauth', 'act', 'dispDeviceauthPending');
		Context::set('success_return_url', $pending_url);

		return new BaseObject();
	}

	/**
	 * Trigger: moduleHandler.init (after)
	 * - Enforces device verification on existing sessions when enforce_mode !== 'login_only'
	 * - Adds '등록 기기 관리' to member menu & loads real-time approval notifier on trusted devices
	 */
	public function triggerModuleInit(&$oModule)
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject();
		}

		$member_srl = (int)$logged_info->member_srl;
		$act = (string)Context::get('act');
		$module = (string)Context::get('module');
		$cfg = self::getConfig();
		$oModel = getModel('deviceauth');

		$trusted = $oModel->getCurrentTrustedDevice($member_srl, true);

		// Enforce existing logged-in sessions when configured ('always_verify' or 'always_logout')
		if (!$trusted && $cfg->enforce_mode !== 'login_only')
		{
			$safe_acts = [
				'dispDeviceauthPending',
				'getDeviceauthCheckStatus',
				'procDeviceauthCompleteLogin',
				'procDeviceauthVerifyRecoveryCode',
				'procDeviceauthSendEmailCode',
				'procDeviceauthVerifyEmailCode',
				'dispMemberLogout',
				'procMemberLogout',
			];
			if (!in_array($act, $safe_acts, true))
			{
				$cur_ver = $oModel->getStatusVersion($member_srl);
				$is_valid_onetime = (
					isset($_SESSION['rx_da_onetime_member'])
					&& (int)$_SESSION['rx_da_onetime_member'] === $member_srl
					&& (int)($_SESSION['rx_da_onetime_ver'] ?? 0) === $cur_ver
				);

				if (!$is_valid_onetime)
				{
					// Only enforce once this account has at least 1 registered trusted device (prevents self-lockout)
					$devices = $oModel->getMemberDevices($member_srl);
					if (!empty($devices))
					{
						$return_url = (string)getRequestUriByServerEnviroment();
						Rhymix\Framework\Session::logout();
						Context::set('is_logged', false);
						Context::set('logged_info', null);

						if ($cfg->enforce_mode === 'always_verify')
						{
							$oModel->createPendingRequest($member_srl, false, $return_url);
							if (Context::getResponseMethod() === 'HTML')
							{
								$pending_url = getNotEncodedUrl('', 'module', 'deviceauth', 'act', 'dispDeviceauthPending');
								header('Location: ' . $pending_url);
								exit;
							}
							return new BaseObject(-1, 'da_verify_required');
						}
						else
						{
							if (Context::getResponseMethod() === 'HTML')
							{
								$login_url = getNotEncodedUrl('', 'act', 'dispMemberLoginForm', 'da_forced_logout', '1');
								header('Location: ' . $login_url);
								exit;
							}
							return new BaseObject(-1, 'da_forced_logout');
						}
					}
				}
			}
		}

		// Add member menu entry
		MemberController::addMemberMenu('dispDeviceauthDevices', '등록 기기 관리');

		// Load approval popup notifier only on HTML responses when using a registered trusted device
		if (Context::getResponseMethod() !== 'HTML' || $module === 'admin')
		{
			return new BaseObject();
		}

		if ($trusted)
		{
			$skin = self::resolveSkin();
			$flag_url = $oModel->ensureStatusFlagFile($member_srl);
			Context::addHtmlHeader('<meta name="da-status-url" content="' . escape($flag_url) . '" />');
			Context::addCSSFile('./modules/deviceauth/skins/' . $skin . '/css/notifier.css');
			Context::addJsFile('./modules/deviceauth/skins/' . $skin . '/js/notifier.js', 'body');
		}

		return new BaseObject();
	}

	/**
	 * Device B polls this endpoint to check if its login request has been approved or denied.
	 */
	public function getDeviceauthCheckStatus()
	{
		$oModel = getModel('deviceauth');
		$req = $oModel->getCurrentPendingRequest();
		if (!$req)
		{
			$this->add('status', 'none');
			return new BaseObject();
		}

		$remaining = (int)$req->expires_at - time();
		$status = (string)$req->status;
		if ($status === 'pending' && $remaining <= 0)
		{
			$status = 'expired';
		}

		$this->add('status', $status);
		$this->add('remaining', max(0, $remaining));
		$this->add('verify_code', substr((string)$req->verify_code, 0, 3) . ' ' . substr((string)$req->verify_code, 3, 3));
		return new BaseObject();
	}

	/**
	 * Device B calls this once status === 'approved' to finalize the Rhymix session.
	 */
	public function procDeviceauthCompleteLogin()
	{
		$oModel = getModel('deviceauth');
		$req = $oModel->getCurrentPendingRequest();
		if (!$req || $req->status !== 'approved' || (int)$req->expires_at < time())
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		$member_srl = (int)$req->member_srl;

		// Mark request consumed immediately to prevent replay
		$upd = new stdClass();
		$upd->request_srl = (int)$req->request_srl;
		$upd->status = 'consumed';
		$upd->remember_device = $req->remember_device;
		$upd->approved_by_device_srl = (int)$req->approved_by_device_srl;
		executeQuery('deviceauth.updateRequestStatus', $upd);
		$oModel->syncStatusFlag($member_srl, false);

		// Register this device if approved with remember_device === 'Y'
		$is_onetime = ($req->remember_device !== 'Y');
		if (!$is_onetime)
		{
			$oModel->registerCurrentDevice($member_srl, false);
		}

		DeviceauthModel::setSecureCookie(DeviceauthModel::PENDING_COOKIE, '', -3600);

		$login_out = $this->completeSessionLogin($member_srl, $req->keep_signed === 'Y', $is_onetime);
		if (!$login_out->toBool())
		{
			return $login_out;
		}

		$redirect_url = !empty($req->return_url) ? (string)$req->return_url : getNotEncodedUrl('');
		$this->add('redirect_url', $redirect_url);
		return new BaseObject();
	}

	/**
	 * Registered trusted devices poll this to receive pending login requests in real time.
	 */
	public function getDeviceauthPendingForMe()
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			$this->add('requests', []);
			return new BaseObject();
		}

		$member_srl = (int)$logged_info->member_srl;
		$oModel = getModel('deviceauth');
		$trusted = $oModel->getCurrentTrustedDevice($member_srl);
		if (!$trusted)
		{
			$this->add('requests', []);
			return new BaseObject();
		}

		$this->add('requests', $oModel->getPendingRequestsForMember($member_srl));
		return new BaseObject();
	}

	public function procDeviceauthApprove()
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject(-1, 'msg_not_permitted');
		}

		$member_srl = (int)$logged_info->member_srl;
		$oModel = getModel('deviceauth');
		$trusted = $oModel->getCurrentTrustedDevice($member_srl);
		if (!$trusted)
		{
			return new BaseObject(-1, 'da_not_trusted');
		}

		$request_srl = (int)Context::get('request_srl');
		$remember = Context::get('remember_device') === 'N' ? 'N' : 'Y';

		$args = new stdClass();
		$args->request_srl = $request_srl;
		$args->member_srl = $member_srl;
		$out = executeQuery('deviceauth.getRequestBySrl', $args);
		if (!$out->toBool() || empty($out->data->request_srl) || $out->data->status !== 'pending' || (int)$out->data->expires_at < time())
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		$upd = new stdClass();
		$upd->request_srl = $request_srl;
		$upd->status = 'approved';
		$upd->remember_device = $remember;
		$upd->approved_by_device_srl = (int)$trusted->device_srl;
		executeQuery('deviceauth.updateRequestStatus', $upd);
		$oModel->syncStatusFlag($member_srl, false);

		$this->setMessage('da_approved');
		return new BaseObject();
	}

	public function procDeviceauthDeny()
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject(-1, 'msg_not_permitted');
		}

		$member_srl = (int)$logged_info->member_srl;
		$oModel = getModel('deviceauth');
		$trusted = $oModel->getCurrentTrustedDevice($member_srl);
		if (!$trusted)
		{
			return new BaseObject(-1, 'da_not_trusted');
		}

		$request_srl = (int)Context::get('request_srl');
		$args = new stdClass();
		$args->request_srl = $request_srl;
		$args->member_srl = $member_srl;
		$out = executeQuery('deviceauth.getRequestBySrl', $args);
		if (!$out->toBool() || empty($out->data->request_srl) || $out->data->status !== 'pending')
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		$upd = new stdClass();
		$upd->request_srl = $request_srl;
		$upd->status = 'denied';
		$upd->remember_device = 'N';
		$upd->approved_by_device_srl = (int)$trusted->device_srl;
		executeQuery('deviceauth.updateRequestStatus', $upd);
		$oModel->syncStatusFlag($member_srl, false);

		$this->setMessage('da_denied');
		return new BaseObject();
	}

	public function procDeviceauthDeleteDevice()
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject(-1, 'msg_not_permitted');
		}

		$member_srl = (int)$logged_info->member_srl;
		$oModel = getModel('deviceauth');
		$trusted = $oModel->getCurrentTrustedDevice($member_srl);
		if (!$trusted)
		{
			return new BaseObject(-1, 'da_not_trusted');
		}

		$device_srl = (int)Context::get('device_srl');
		if (!$device_srl)
		{
			return new BaseObject(-1, 'msg_invalid_request');
		}

		$target = $oModel->getDeviceBySrl($member_srl, $device_srl);
		if (!$target)
		{
			return new BaseObject(-1, 'msg_invalid_request');
		}

		// Protect primary device from deletion by secondary trusted devices
		$cfg = self::getConfig();
		if ($cfg->protect_primary === 'Y' && $target->is_primary === 'Y' && $trusted->is_primary !== 'Y')
		{
			return new BaseObject(-1, 'da_primary_protected');
		}

		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->device_srl = $device_srl;
		executeQuery('deviceauth.deleteDevice', $args);

		if ($target->is_primary === 'Y')
		{
			$oModel->ensurePrimaryExists($member_srl);
		}
		$oModel->syncStatusFlag($member_srl, true);

		$this->setMessage('da_device_deleted');
		return new BaseObject();
	}

	public function procDeviceauthTransferPrimary()
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject(-1, 'msg_not_permitted');
		}

		$member_srl = (int)$logged_info->member_srl;
		$oModel = getModel('deviceauth');
		$trusted = $oModel->getCurrentTrustedDevice($member_srl);
		if (!$trusted || $trusted->is_primary !== 'Y')
		{
			return new BaseObject(-1, 'da_primary_only');
		}

		$device_srl = (int)Context::get('device_srl');
		if (!$device_srl || !$oModel->promotePrimaryDevice($member_srl, $device_srl))
		{
			return new BaseObject(-1, 'msg_invalid_request');
		}

		$this->setMessage('da_primary_transferred');
		return new BaseObject();
	}

	public function procDeviceauthRenameDevice()
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject(-1, 'msg_not_permitted');
		}

		$member_srl = (int)$logged_info->member_srl;
		$oModel = getModel('deviceauth');
		$trusted = $oModel->getCurrentTrustedDevice($member_srl);
		if (!$trusted)
		{
			return new BaseObject(-1, 'da_not_trusted');
		}

		$device_srl = (int)Context::get('device_srl');
		$device_name = trim(strip_tags((string)Context::get('device_name')));
		if (!$device_srl || $device_name === '')
		{
			return new BaseObject(-1, 'msg_invalid_request');
		}

		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->device_srl = $device_srl;
		$args->device_name = mb_substr($device_name, 0, 80, 'UTF-8');
		executeQuery('deviceauth.updateDeviceName', $args);

		$this->setMessage('da_device_renamed');
		return new BaseObject();
	}

	/**
	 * Issue 8 one-time recovery codes (returned in plaintext once; stored hashed in DB).
	 */
	public function procDeviceauthGenerateRecoveryCodes()
	{
		$cfg = self::getConfig();
		if ($cfg->allow_recovery_codes !== 'Y')
		{
			return new BaseObject(-1, 'da_recovery_disabled');
		}

		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject(-1, 'msg_not_permitted');
		}

		$member_srl = (int)$logged_info->member_srl;
		$oModel = getModel('deviceauth');
		$trusted = $oModel->getCurrentTrustedDevice($member_srl);
		if (!$trusted)
		{
			return new BaseObject(-1, 'da_not_trusted');
		}
		if ($cfg->protect_primary === 'Y' && $trusted->is_primary !== 'Y')
		{
			return new BaseObject(-1, 'da_primary_only');
		}

		$codes = $oModel->generateRecoveryCodes($member_srl, 8);
		$this->add('codes', $codes);
		$this->add('remaining_count', count($codes));
		return new BaseObject();
	}

	/**
	 * Authenticate a pending device using a one-time recovery code (promotes it to new Primary Device).
	 */
	public function procDeviceauthVerifyRecoveryCode()
	{
		$cfg = self::getConfig();
		if ($cfg->allow_recovery_codes !== 'Y')
		{
			return new BaseObject(-1, 'da_recovery_disabled');
		}

		$oModel = getModel('deviceauth');
		$req = $oModel->getCurrentPendingRequest();
		if (!$req || $req->status !== 'pending' || (int)$req->expires_at < time())
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		$req_srl = (int)$req->request_srl;
		$state = $oModel->getRequestState($req_srl);
		$fails = (int)($state['rec_fails'] ?? 0);
		if ($fails >= 5)
		{
			return new BaseObject(-1, 'da_recovery_locked');
		}

		$input_code = trim((string)Context::get('recovery_code'));
		$member_srl = (int)$req->member_srl;
		if (!$oModel->consumeRecoveryCode($member_srl, $input_code))
		{
			$fails++;
			$state['rec_fails'] = $fails;
			$oModel->saveRequestState($req_srl, $state);
			if ($fails >= 5)
			{
				$upd = new stdClass();
				$upd->request_srl = $req_srl;
				$upd->status = 'denied';
				$upd->remember_device = 'N';
				$upd->approved_by_device_srl = 0;
				executeQuery('deviceauth.updateRequestStatus', $upd);
				$oModel->syncStatusFlag($member_srl, false);
				$oModel->clearRequestState($req_srl);
				return new BaseObject(-1, 'da_recovery_locked');
			}
			return new BaseObject(-1, sprintf('복구 코드가 올바르지 않거나 이미 사용되었습니다. (%d/5회 실패)', $fails));
		}

		$oModel->clearRequestState($req_srl);

		// Consume pending request & register recovered device as new Primary Device
		$upd = new stdClass();
		$upd->request_srl = $req_srl;
		$upd->status = 'consumed';
		$upd->remember_device = 'Y';
		$upd->approved_by_device_srl = 0;
		executeQuery('deviceauth.updateRequestStatus', $upd);

		$oModel->registerCurrentDevice($member_srl, true);
		DeviceauthModel::setSecureCookie(DeviceauthModel::PENDING_COOKIE, '', -3600);

		$login_out = $this->completeSessionLogin($member_srl, $req->keep_signed === 'Y', false);
		if (!$login_out->toBool())
		{
			return $login_out;
		}

		$redirect_url = !empty($req->return_url) ? (string)$req->return_url : getNotEncodedUrl('');
		$this->add('redirect_url', $redirect_url);
		return new BaseObject();
	}

	/**
	 * Optional email recovery: send a 6-digit one-time verification code to the account's registered email.
	 */
	public function procDeviceauthSendEmailCode()
	{
		$cfg = self::getConfig();
		if ($cfg->allow_email_recovery !== 'Y')
		{
			return new BaseObject(-1, 'da_recovery_disabled');
		}

		$oModel = getModel('deviceauth');
		$req = $oModel->getCurrentPendingRequest();
		if (!$req || $req->status !== 'pending' || (int)$req->expires_at < time())
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		$req_srl = (int)$req->request_srl;
		$state = $oModel->getRequestState($req_srl);

		$lock_until = (int)($state['email_lock_until'] ?? 0);
		if ($lock_until > time())
		{
			$wait = $lock_until - time();
			return new BaseObject(-1, sprintf('인증 코드를 5회 연속 잘못 입력하여 %d초간 정지 중입니다. 잠시 후 다시 시도해 주세요.', $wait));
		}

		$last_sent = (int)($state['email_sent_at'] ?? 0);
		if ($last_sent > 0 && (time() - $last_sent) < 60)
		{
			$wait = 60 - (time() - $last_sent);
			return new BaseObject(-1, sprintf('잠시 후(%d초 뒤) 다시 이메일을 요청해 주세요.', $wait));
		}

		$member_info = MemberModel::getMemberInfoByMemberSrl((int)$req->member_srl);
		if (!$member_info || empty($member_info->email_address))
		{
			return new BaseObject(-1, 'da_email_failed');
		}

		$code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
		$state['email_hash'] = DeviceauthModel::hashToken($req_srl . ':' . $code);
		$state['email_expires'] = time() + 300;
		$state['email_fails'] = 0;
		$state['email_sent_at'] = time();
		$state['email_lock_until'] = 0;
		$oModel->saveRequestState($req_srl, $state);

		try
		{
			$site_title = Context::getSiteTitle() ?: 'Site';
			$mail = new \Rhymix\Framework\Mail();
			$mail->setSubject('[' . $site_title . '] 새 기기 로그인 복구 인증 코드');
			$mail->setBody(
				'<div style="font-family:sans-serif;line-height:1.7;color:#222">'
				. '<h2 style="margin:0 0 12px">새 기기 로그인 복구 인증 코드</h2>'
				. '<p>아래 6자리 인증 코드를 5분 이내에 입력해 주세요.</p>'
				. '<div style="font-size:28px;font-weight:700;letter-spacing:6px;padding:14px 20px;background:#f5f7fa;border:1px solid #d9e1ea;border-radius:8px;display:inline-block;margin:10px 0">'
				. substr($code, 0, 3) . ' ' . substr($code, 3, 3)
				. '</div>'
				. '<p style="font-size:13px;color:#666">요청 기기: ' . escape((string)$req->device_name) . ' / IP: ' . escape((string)$req->ipaddress) . '</p>'
				. '<p style="font-size:12px;color:#888">본인이 요청하지 않은 경우 이 메일을 무시하고 비밀번호를 즉시 변경해 주세요.</p>'
				. '</div>'
			);
			$mail->addTo($member_info->email_address, $member_info->nick_name ?: '');
			if (!$mail->send())
			{
				return new BaseObject(-1, 'da_email_failed');
			}
		}
		catch (\Throwable $e)
		{
			return new BaseObject(-1, 'da_email_failed');
		}

		$this->setMessage('da_email_sent');
		return new BaseObject();
	}

	/**
	 * Verify the 6-digit email recovery code and register current device as new Primary Device.
	 */
	public function procDeviceauthVerifyEmailCode()
	{
		$cfg = self::getConfig();
		if ($cfg->allow_email_recovery !== 'Y')
		{
			return new BaseObject(-1, 'da_recovery_disabled');
		}

		$oModel = getModel('deviceauth');
		$req = $oModel->getCurrentPendingRequest();
		if (!$req || $req->status !== 'pending' || (int)$req->expires_at < time())
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		$req_srl = (int)$req->request_srl;
		$state = $oModel->getRequestState($req_srl);

		$lock_until = (int)($state['email_lock_until'] ?? 0);
		if ($lock_until > time())
		{
			$wait = $lock_until - time();
			return new BaseObject(-1, sprintf('인증 코드를 5회 연속 잘못 입력하여 %d초간 정지 중입니다. 잠시 후 다시 시도해 주세요.', $wait));
		}

		if (empty($state['email_hash']) || (int)($state['email_expires'] ?? 0) < time())
		{
			return new BaseObject(-1, 'da_email_invalid');
		}

		$fails = (int)($state['email_fails'] ?? 0);
		$digits = preg_replace('/[^0-9]/', '', (string)Context::get('email_code'));
		$expected = (string)$state['email_hash'];
		$actual = DeviceauthModel::hashToken($req_srl . ':' . $digits);
		if (strlen($digits) !== 6 || !hash_equals($expected, $actual))
		{
			$fails++;
			$state['email_fails'] = $fails;
			if ($fails >= 5)
			{
				$state['email_hash'] = '';
				$state['email_expires'] = 0;
				$state['email_fails'] = 0;
				$state['email_lock_until'] = time() + 60;
				$oModel->saveRequestState($req_srl, $state);
				return new BaseObject(-1, '이메일 인증 코드를 5회 연속 잘못 입력하여 60초간 정지되었습니다. 1분 후 코드를 다시 발송해 주세요.');
			}
			$oModel->saveRequestState($req_srl, $state);
			return new BaseObject(-1, sprintf('이메일 인증 코드가 올바르지 않습니다. (%d/5회 실패)', $fails));
		}

		$oModel->clearRequestState($req_srl);

		$member_srl = (int)$req->member_srl;
		$upd = new stdClass();
		$upd->request_srl = $req_srl;
		$upd->status = 'consumed';
		$upd->remember_device = 'Y';
		$upd->approved_by_device_srl = 0;
		executeQuery('deviceauth.updateRequestStatus', $upd);

		$oModel->registerCurrentDevice($member_srl, true);
		DeviceauthModel::setSecureCookie(DeviceauthModel::PENDING_COOKIE, '', -3600);

		$login_out = $this->completeSessionLogin($member_srl, $req->keep_signed === 'Y', false);
		if (!$login_out->toBool())
		{
			return $login_out;
		}

		$redirect_url = !empty($req->return_url) ? (string)$req->return_url : getNotEncodedUrl('');
		$this->add('redirect_url', $redirect_url);
		return new BaseObject();
	}
}

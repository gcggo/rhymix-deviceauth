<?php

class DeviceauthController extends Deviceauth
{
	public static bool $bypass_trigger = false;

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

		// Destroy the newly issued session and any autologin cookie immediately
		Rhymix\Framework\Session::logout();

		// Create pending approval request & set HttpOnly pending cookie
		$oModel->createPendingRequest($member_srl, $keep_signed, $return_url);

		// Redirect procMemberLogin (works for both standard POST and rx_ajax JSON login!)
		$pending_url = getNotEncodedUrl('', 'module', 'deviceauth', 'act', 'dispDeviceauthPending');
		Context::set('success_return_url', $pending_url);

		return new BaseObject();
	}

	/**
	 * Trigger: moduleHandler.init (after)
	 * Adds '등록 기기 관리' to member menu & loads real-time approval notifier on trusted devices.
	 */
	public function triggerModuleInit(&$oModule)
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject();
		}

		// Add member menu entry
		MemberController::addMemberMenu('dispDeviceauthDevices', '등록 기기 관리');

		// Load approval popup notifier only on HTML responses when using a registered trusted device
		if (Context::getResponseMethod() !== 'HTML' || Context::get('module') === 'admin')
		{
			return new BaseObject();
		}

		$oModel = getModel('deviceauth');
		$trusted = $oModel->getCurrentTrustedDevice((int)$logged_info->member_srl);
		if ($trusted)
		{
			$skin = self::resolveSkin();
			$flag_url = $oModel->ensureStatusFlagFile((int)$logged_info->member_srl);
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
		if (!$req)
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		if ($req->status !== 'approved' || (int)$req->expires_at < time())
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		$member_srl = (int)$req->member_srl;
		$member_info = MemberModel::getMemberInfoByMemberSrl($member_srl);
		if (!$member_info || empty($member_info->member_srl))
		{
			return new BaseObject(-1, 'da_invalid_request');
		}

		// Mark request consumed immediately to prevent replay
		$upd = new stdClass();
		$upd->request_srl = (int)$req->request_srl;
		$upd->status = 'consumed';
		$upd->remember_device = $req->remember_device;
		$upd->approved_by_device_srl = (int)$req->approved_by_device_srl;
		executeQuery('deviceauth.updateRequestStatus', $upd);
		$oModel->syncStatusFlag($member_srl);

		// Register this device if approved with remember_device === 'Y'
		if ($req->remember_device === 'Y')
		{
			$oModel->registerCurrentDevice($member_srl, false);
		}

		// Clear temporary pending cookie
		DeviceauthModel::setSecureCookie(DeviceauthModel::PENDING_COOKIE, '', -3600);

		// Establish genuine Rhymix login session (bypassing deviceauth trigger)
		$m_cfg = MemberModel::getMemberConfig();
		$login_id = (!empty($m_cfg->identifiers) && !in_array('user_id', $m_cfg->identifiers) && in_array('email_address', $m_cfg->identifiers))
			? $member_info->email_address
			: ($member_info->user_id ?: $member_info->email_address);

		self::$bypass_trigger = true;
		try
		{
			$oMemberController = getController('member');
			$login_out = $oMemberController->doLogin($login_id, '', $req->keep_signed === 'Y');
			if (!$login_out->toBool())
			{
				return $login_out;
			}
		}
		finally
		{
			self::$bypass_trigger = false;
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
		$oModel->syncStatusFlag($member_srl);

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
		$oModel->syncStatusFlag($member_srl);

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

		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->device_srl = $device_srl;
		executeQuery('deviceauth.deleteDevice', $args);

		$this->setMessage('da_device_deleted');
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
}

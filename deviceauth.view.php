<?php

class DeviceauthView extends Deviceauth
{
	public function init()
	{
		$skin = self::resolveSkin();
		$this->setTemplatePath($this->module_path . 'skins/' . $skin . '/');
		if (!is_object($this->module_info))
		{
			$this->module_info = new stdClass();
		}
		$this->module_info->layout_srl = -1;
		$this->module_info->mlayout_srl = -1;
		$this->module_info->browser_title = '기기 인증 보안';
	}

	public function dispDeviceauthPending()
	{
		$oModel = getModel('deviceauth');
		$req = $oModel->getCurrentPendingRequest();

		if (!$req)
		{
			Context::set('da_req', null);
			$this->setTemplateFile('pending');
			return;
		}

		$remaining = max(0, (int)$req->expires_at - time());
		$status = (string)$req->status;
		if ($status === 'pending' && $remaining <= 0)
		{
			$status = 'expired';
		}

		$cfg = self::getConfig();
		$member_srl = (int)$req->member_srl;
		$member_info = MemberModel::getMemberInfoByMemberSrl($member_srl);
		$rec_count = ($cfg->allow_recovery_codes === 'Y') ? $oModel->countUnusedRecoveryCodes($member_srl) : 0;

		Context::set('da_req', $req);
		Context::set('da_status', $status);
		Context::set('da_remaining', $remaining);
		Context::set('da_code', substr((string)$req->verify_code, 0, 3) . ' ' . substr((string)$req->verify_code, 3, 3));
		Context::set('da_nick', $member_info ? $member_info->nick_name : '');
		Context::set('da_allow_recovery_codes', $cfg->allow_recovery_codes === 'Y');
		Context::set('da_has_recovery_codes', $rec_count > 0);
		Context::set('da_allow_email_recovery', $cfg->allow_email_recovery === 'Y' && $member_info && !empty($member_info->email_address));
		Context::set('da_masked_email', ($member_info && !empty($member_info->email_address)) ? DeviceauthModel::maskEmail((string)$member_info->email_address) : '');

		$this->setTemplateFile('pending');
	}

	public function dispDeviceauthDevices()
	{
		$logged_info = Context::get('logged_info');
		if (empty($logged_info) || empty($logged_info->member_srl))
		{
			return new BaseObject(-1, 'msg_not_permitted');
		}

		$member_srl = (int)$logged_info->member_srl;
		$oModel = getModel('deviceauth');
		$cfg = self::getConfig();
		$devices = $oModel->getMemberDevices($member_srl);
		$current = $oModel->getCurrentTrustedDevice($member_srl);
		$pending = $current ? $oModel->getPendingRequestsForMember($member_srl) : [];
		$is_primary = ($current && $current->is_primary === 'Y');
		$can_manage_recovery = $current && ($cfg->protect_primary !== 'Y' || $is_primary);
		$rec_count = ($cfg->allow_recovery_codes === 'Y') ? $oModel->countUnusedRecoveryCodes($member_srl) : 0;

		$cur_ver = $oModel->getStatusVersion($member_srl);
		$is_onetime_verified = (
			!$current
			&& isset($_SESSION['rx_da_onetime_member'])
			&& (int)$_SESSION['rx_da_onetime_member'] === $member_srl
			&& (int)($_SESSION['rx_da_onetime_ver'] ?? 0) === $cur_ver
		);

		$this->module_info->browser_title = '등록 기기 관리';
		Context::set('da_devices', $devices);
		Context::set('da_current_srl', $current ? (int)$current->device_srl : 0);
		Context::set('da_is_trusted', (bool)$current);
		Context::set('da_is_primary', $is_primary);
		Context::set('da_protect_primary', $cfg->protect_primary === 'Y');
		Context::set('da_allow_recovery_codes', $cfg->allow_recovery_codes === 'Y');
		Context::set('da_can_manage_recovery', $can_manage_recovery);
		Context::set('da_recovery_count', $rec_count);
		Context::set('da_is_onetime_verified', $is_onetime_verified);
		Context::set('da_enforce_mode', $cfg->enforce_mode);
		Context::set('da_pending_list', $pending);

		$this->setTemplateFile('devices');
	}
}

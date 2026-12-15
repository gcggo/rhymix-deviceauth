<?php

class DeviceauthAdminController extends Deviceauth
{
	public function procDeviceauthAdminResetUser()
	{
		$member_srl = (int)Context::get('member_srl');
		if (!$member_srl)
		{
			return new BaseObject(-1, 'msg_invalid_request');
		}
		$args = new stdClass();
		$args->member_srl = $member_srl;
		executeQuery('deviceauth.deleteDevicesByMember', $args);
		executeQuery('deviceauth.deleteRequestsByMember', $args);
		executeQuery('deviceauth.deleteRecoveryCodesByMember', $args);
		getModel('deviceauth')->syncStatusFlag($member_srl, true);

		$this->setMessage('success_deleted');
		$this->setRedirectUrl(Context::get('success_return_url') ?: getNotEncodedUrl('', 'module', 'admin', 'act', 'dispDeviceauthAdminList'));
		return new BaseObject();
	}

	public function procDeviceauthAdminDeleteDevice()
	{
		$member_srl = (int)Context::get('member_srl');
		$device_srl = (int)Context::get('device_srl');
		if (!$member_srl || !$device_srl)
		{
			return new BaseObject(-1, 'msg_invalid_request');
		}
		$oModel = getModel('deviceauth');
		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->device_srl = $device_srl;
		executeQuery('deviceauth.deleteDevice', $args);
		$oModel->ensurePrimaryExists($member_srl);
		$oModel->syncStatusFlag($member_srl, true);

		$this->setMessage('success_deleted');
		$this->setRedirectUrl(Context::get('success_return_url') ?: getNotEncodedUrl('', 'module', 'admin', 'act', 'dispDeviceauthAdminList'));
		return new BaseObject();
	}

	public function procDeviceauthAdminSaveConfig()
	{
		$skin = trim((string)Context::get('skin'));
		if ($skin !== 'auto' && (!preg_match('/^[a-zA-Z0-9_-]+$/', $skin) || !is_dir($this->module_path . 'skins/' . $skin)))
		{
			$skin = 'auto';
		}

		$enforce_mode = trim((string)Context::get('enforce_mode'));
		if (!in_array($enforce_mode, ['login_only', 'always_verify', 'always_logout'], true))
		{
			$enforce_mode = 'login_only';
		}

		$protect_primary = (Context::get('protect_primary') === 'N') ? 'N' : 'Y';
		$allow_recovery_codes = (Context::get('allow_recovery_codes') === 'N') ? 'N' : 'Y';
		$allow_email_recovery = (Context::get('allow_email_recovery') === 'Y') ? 'Y' : 'N';

		$oModuleModel = getModel('module');
		$oModuleController = getController('module');
		$config = $oModuleModel->getModuleConfig('deviceauth');
		if (!is_object($config))
		{
			$config = new stdClass();
		}
		$config->skin = $skin;
		$config->enforce_mode = $enforce_mode;
		$config->protect_primary = $protect_primary;
		$config->allow_recovery_codes = $allow_recovery_codes;
		$config->allow_email_recovery = $allow_email_recovery;
		$oModuleController->insertModuleConfig('deviceauth', $config);

		$this->setMessage('success_updated');
		$this->setRedirectUrl(getNotEncodedUrl('', 'module', 'admin', 'act', 'dispDeviceauthAdminList'));
		return new BaseObject();
	}
}

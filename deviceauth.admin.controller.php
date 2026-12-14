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
		getModel('deviceauth')->syncStatusFlag($member_srl);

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
		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->device_srl = $device_srl;
		executeQuery('deviceauth.deleteDevice', $args);
		getModel('deviceauth')->syncStatusFlag($member_srl);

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

		$oModuleModel = getModel('module');
		$oModuleController = getController('module');
		$config = $oModuleModel->getModuleConfig('deviceauth');
		if (!is_object($config))
		{
			$config = new stdClass();
		}
		$config->skin = $skin;
		$oModuleController->insertModuleConfig('deviceauth', $config);

		$this->setMessage('success_updated');
		$this->setRedirectUrl(getNotEncodedUrl('', 'module', 'admin', 'act', 'dispDeviceauthAdminList'));
		return new BaseObject();
	}
}

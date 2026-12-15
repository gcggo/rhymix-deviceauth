<?php

class Deviceauth extends ModuleObject
{
	private static $triggers = [
		['member.doLogin', 'deviceauth', 'controller', 'triggerAfterLogin', 'after'],
		['moduleHandler.init', 'deviceauth', 'controller', 'triggerModuleInit', 'after'],
	];

	public function moduleInstall()
	{
		self::ensureTables();
		self::ensureTriggers();
		return new BaseObject();
	}

	public function checkUpdate()
	{
		$oDB = DB::getInstance();
		if (
			!$oDB->isTableExists('deviceauth_devices')
			|| !$oDB->isTableExists('deviceauth_requests')
			|| !$oDB->isTableExists('deviceauth_recovery_codes')
		)
		{
			return true;
		}
		$oModuleModel = getModel('module');
		foreach (self::$triggers as $t)
		{
			if (!$oModuleModel->getTrigger($t[0], $t[1], $t[2], $t[3], $t[4]))
			{
				return true;
			}
		}
		return false;
	}

	public function moduleUpdate()
	{
		self::ensureTables();
		self::ensureTriggers();
		return new BaseObject(0, 'success_updated');
	}

	public function recompileCache()
	{
	}

	public static function getConfig(): object
	{
		$oModuleModel = getModel('module');
		$raw = $oModuleModel ? $oModuleModel->getModuleConfig('deviceauth') : null;
		$cfg = new stdClass();
		$cfg->skin = (is_object($raw) && !empty($raw->skin)) ? (string)$raw->skin : 'auto';
		$cfg->enforce_mode = (is_object($raw) && in_array((string)($raw->enforce_mode ?? ''), ['login_only', 'always_verify', 'always_logout'], true))
			? (string)$raw->enforce_mode
			: 'login_only';
		$cfg->protect_primary = (is_object($raw) && isset($raw->protect_primary) && $raw->protect_primary === 'N') ? 'N' : 'Y';
		$cfg->allow_recovery_codes = (is_object($raw) && isset($raw->allow_recovery_codes) && $raw->allow_recovery_codes === 'N') ? 'N' : 'Y';
		$cfg->allow_email_recovery = (is_object($raw) && isset($raw->allow_email_recovery) && $raw->allow_email_recovery === 'Y') ? 'Y' : 'N';
		return $cfg;
	}

	public static function ensureTables(): void
	{
		$oDB = DB::getInstance();
		$schema_dir = __DIR__ . '/schemas/';
		if (!$oDB->isTableExists('deviceauth_devices'))
		{
			$oDB->createTableByXmlFile($schema_dir . 'deviceauth_devices.xml');
		}
		if (!$oDB->isTableExists('deviceauth_requests'))
		{
			$oDB->createTableByXmlFile($schema_dir . 'deviceauth_requests.xml');
		}
		if (!$oDB->isTableExists('deviceauth_recovery_codes'))
		{
			$oDB->createTableByXmlFile($schema_dir . 'deviceauth_recovery_codes.xml');
		}
	}

	public static function resolveSkin(): string
	{
		$cfg = self::getConfig();
		if (!empty($cfg->skin) && $cfg->skin !== 'auto' && preg_match('/^[a-zA-Z0-9_-]+$/', $cfg->skin))
		{
			if (is_dir(__DIR__ . '/skins/' . $cfg->skin))
			{
				return $cfg->skin;
			}
		}

		return 'default';
	}

	public static function ensureTriggers(): void
	{
		$oModuleModel = getModel('module');
		$oModuleController = getController('module');
		foreach (self::$triggers as $t)
		{
			if (!$oModuleModel->getTrigger($t[0], $t[1], $t[2], $t[3], $t[4]))
			{
				$oModuleController->insertTrigger($t[0], $t[1], $t[2], $t[3], $t[4]);
			}
		}
	}
}

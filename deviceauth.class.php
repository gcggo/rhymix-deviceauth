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
		if (!$oDB->isTableExists('deviceauth_devices') || !$oDB->isTableExists('deviceauth_requests'))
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
	}

	public static function resolveSkin(): string
	{
		$oModuleModel = getModel('module');
		$config = $oModuleModel ? $oModuleModel->getModuleConfig('deviceauth') : null;
		if (is_object($config) && !empty($config->skin) && $config->skin !== 'auto' && preg_match('/^[a-zA-Z0-9_-]+$/', $config->skin))
		{
			if (is_dir(__DIR__ . '/skins/' . $config->skin))
			{
				return $config->skin;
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

<?php

class DeviceauthAdminView extends Deviceauth
{
	public function init()
	{
		$this->setTemplatePath($this->module_path . 'tpl');
	}

	public function dispDeviceauthAdminList()
	{
		self::ensureTables();
		self::ensureTriggers();

		$filter_member = (int)Context::get('filter_member');
		$search_keyword = trim((string)Context::get('search_keyword'));

		$out = executeQueryArray('deviceauth.getAllDevices');
		$list = $out->data ?: [];

		$member_cache = [];
		$all_members = [];
		$grouped = [];

		foreach ($list as $row)
		{
			$msrl = (int)$row->member_srl;
			if (!isset($member_cache[$msrl]))
			{
				$m = MemberModel::getMemberInfoByMemberSrl($msrl);
				$member_cache[$msrl] = (object)[
					'member_srl' => $msrl,
					'user_id' => $m ? (string)$m->user_id : '',
					'nick_name' => $m ? (string)$m->nick_name : ('#' . $msrl),
					'email_address' => $m ? (string)$m->email_address : '',
				];
			}
			$minfo = $member_cache[$msrl];
			$row->user_id = $minfo->user_id;
			$row->nick_name = $minfo->nick_name;
			$row->email_address = $minfo->email_address;

			if (!isset($all_members[$msrl]))
			{
				$all_members[$msrl] = (object)[
					'member_srl' => $msrl,
					'user_id' => $minfo->user_id,
					'nick_name' => $minfo->nick_name,
					'email_address' => $minfo->email_address,
					'device_count' => 0,
				];
			}
			$all_members[$msrl]->device_count++;

			// Apply member dropdown filter
			if ($filter_member > 0 && $msrl !== $filter_member)
			{
				continue;
			}

			// Apply keyword search filter (nickname, user_id, email, device_name, ip)
			if ($search_keyword !== '')
			{
				$haystack = mb_strtolower(
					$row->nick_name . ' ' . $row->user_id . ' ' . $row->email_address . ' ' . $row->device_name . ' ' . $row->ipaddress,
					'UTF-8'
				);
				if (mb_strpos($haystack, mb_strtolower($search_keyword, 'UTF-8')) === false)
				{
					continue;
				}
			}

			if (!isset($grouped[$msrl]))
			{
				$grouped[$msrl] = (object)[
					'member_srl' => $msrl,
					'user_id' => $minfo->user_id,
					'nick_name' => $minfo->nick_name,
					'email_address' => $minfo->email_address,
					'last_seen' => $row->last_seen,
					'devices' => [],
				];
			}
			if ((string)$row->last_seen > (string)$grouped[$msrl]->last_seen)
			{
				$grouped[$msrl]->last_seen = $row->last_seen;
			}
			$grouped[$msrl]->devices[] = $row;
		}

		// Sort devices within each member group: primary first, then newest last_seen
		foreach ($grouped as $g)
		{
			usort($g->devices, function ($a, $b) {
				if ($a->is_primary !== $b->is_primary)
				{
					return ($a->is_primary === 'Y') ? -1 : 1;
				}
				return strcmp((string)$b->last_seen, (string)$a->last_seen);
			});
		}

		$oModuleModel = getModel('module');
		$config = $oModuleModel ? $oModuleModel->getModuleConfig('deviceauth') : null;
		$skin_dirs = array_map('basename', glob(__DIR__ . '/skins/*', GLOB_ONLYDIR) ?: []);

		Context::set('da_skins', $skin_dirs ?: ['default']);
		Context::set('da_skin', (is_object($config) && !empty($config->skin) && $config->skin !== 'auto') ? (string)$config->skin : 'default');
		Context::set('da_all_members', array_values($all_members));
		Context::set('da_member_groups', array_values($grouped));
		Context::set('da_total_devices', count($list));
		Context::set('da_total_members', count($all_members));
		Context::set('da_filter_member', $filter_member);
		Context::set('da_search_keyword', $search_keyword);
		Context::set('device_list', $list);
		$this->setTemplateFile('list');
	}
}

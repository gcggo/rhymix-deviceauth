<?php

class DeviceauthModel extends Deviceauth
{
	public const DEVICE_COOKIE = 'rx_da_device_token';
	public const PENDING_COOKIE = 'rx_da_pending_token';
	public const REQUEST_TTL = 300; // 5 minutes

	public static function getStatusFlagPath(int $member_srl): string
	{
		$salt = (string)(config('crypto.authentication_key') ?: __DIR__);
		$key = substr(hash('sha256', 'da_flag:' . $member_srl . ':' . $salt), 0, 16);
		return \RX_BASEDIR . 'files/cache/deviceauth/s_' . $key . '.json';
	}

	public static function getStatusFlagUrl(int $member_srl): string
	{
		$salt = (string)(config('crypto.authentication_key') ?: __DIR__);
		$key = substr(hash('sha256', 'da_flag:' . $member_srl . ':' . $salt), 0, 16);
		return '/files/cache/deviceauth/s_' . $key . '.json';
	}

	public function getStatusVersion(int $member_srl): int
	{
		$path = self::getStatusFlagPath($member_srl);
		if (file_exists($path))
		{
			$data = json_decode((string)@file_get_contents($path), true);
			if (is_array($data) && !empty($data['v']))
			{
				return (int)$data['v'];
			}
		}
		return 1;
	}

	public function syncStatusFlag(int $member_srl, bool $bump_version = false): string
	{
		$dir = \RX_BASEDIR . 'files/cache/deviceauth';
		if (!is_dir($dir))
		{
			@mkdir($dir, 0755, true);
		}
		$pending = $this->getPendingRequestsForMember($member_srl);
		$max_exp = 0;
		foreach ($pending as $p)
		{
			$exp = time() + (int)$p['remaining'];
			if ($exp > $max_exp)
			{
				$max_exp = $exp;
			}
		}
		$path = self::getStatusFlagPath($member_srl);
		$ver = $this->getStatusVersion($member_srl);
		if ($bump_version || $ver <= 1)
		{
			$ver = max(time(), $ver + 1);
		}
		@file_put_contents($path, json_encode(['p' => $max_exp, 'v' => $ver]), LOCK_EX);
		return self::getStatusFlagUrl($member_srl);
	}

	public function ensureStatusFlagFile(int $member_srl): string
	{
		$path = self::getStatusFlagPath($member_srl);
		if (!file_exists($path))
		{
			return $this->syncStatusFlag($member_srl, false);
		}
		return self::getStatusFlagUrl($member_srl);
	}

	private static function getRequestStatePath(int $request_srl): string
	{
		$salt = (string)(config('crypto.authentication_key') ?: __DIR__);
		$key = substr(hash('sha256', 'da_req_state:' . $request_srl . ':' . $salt), 0, 24);
		return \RX_BASEDIR . 'files/cache/deviceauth/req_' . $key . '.php';
	}

	public function getRequestState(int $request_srl): array
	{
		$path = self::getRequestStatePath($request_srl);
		if (!file_exists($path))
		{
			return [];
		}
		if (function_exists('opcache_invalidate'))
		{
			@opcache_invalidate($path, true);
		}
		$data = @include $path;
		return is_array($data) ? $data : [];
	}

	public function saveRequestState(int $request_srl, array $state): void
	{
		$dir = \RX_BASEDIR . 'files/cache/deviceauth';
		if (!is_dir($dir))
		{
			@mkdir($dir, 0755, true);
		}
		$path = self::getRequestStatePath($request_srl);
		@file_put_contents($path, "<?php\nreturn " . var_export($state, true) . ";\n", LOCK_EX);
		if (function_exists('opcache_invalidate'))
		{
			@opcache_invalidate($path, true);
		}
	}

	public function clearRequestState(int $request_srl): void
	{
		$path = self::getRequestStatePath($request_srl);
		if (file_exists($path))
		{
			@unlink($path);
		}
	}

	public static function parseDeviceName(?string $ua = null): string
	{
		$ua = (string)($ua ?? ($_SERVER['HTTP_USER_AGENT'] ?? ''));
		$os = 'Unknown OS';
		if (stripos($ua, 'iPhone') !== false) $os = 'iPhone';
		elseif (stripos($ua, 'iPad') !== false) $os = 'iPad';
		elseif (stripos($ua, 'Android') !== false) $os = 'Android';
		elseif (stripos($ua, 'Macintosh') !== false || stripos($ua, 'Mac OS X') !== false) $os = 'macOS';
		elseif (stripos($ua, 'Windows') !== false) $os = 'Windows';
		elseif (stripos($ua, 'Linux') !== false) $os = 'Linux';

		$browser = 'Browser';
		if (stripos($ua, 'Edg/') !== false || stripos($ua, 'Edge/') !== false) $browser = 'Edge';
		elseif (stripos($ua, 'Whale/') !== false) $browser = 'Whale';
		elseif (stripos($ua, 'SamsungBrowser') !== false) $browser = 'Samsung Internet';
		elseif (stripos($ua, 'KAKAOTALK') !== false) $browser = 'KakaoTalk';
		elseif (stripos($ua, 'NAVER') !== false) $browser = 'Naver App';
		elseif (stripos($ua, 'Chrome/') !== false || stripos($ua, 'CriOS/') !== false) $browser = 'Chrome';
		elseif (stripos($ua, 'Firefox/') !== false || stripos($ua, 'FxiOS/') !== false) $browser = 'Firefox';
		elseif (stripos($ua, 'Safari/') !== false) $browser = 'Safari';

		return $os . ' · ' . $browser;
	}

	public static function hashToken(string $raw): string
	{
		return hash('sha256', $raw);
	}

	public static function hashRecoveryCode(int $member_srl, string $raw): string
	{
		$normalized = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $raw));
		$salt = (string)(config('crypto.authentication_key') ?: __DIR__);
		return hash('sha256', 'da_rec:' . $member_srl . ':' . $normalized . ':' . $salt);
	}

	public static function maskEmail(string $email): string
	{
		$parts = explode('@', $email, 2);
		if (count($parts) !== 2)
		{
			return '***';
		}
		$local = $parts[0];
		$keep = min(2, max(1, strlen($local) - 1));
		return substr($local, 0, $keep) . str_repeat('*', max(3, strlen($local) - $keep)) . '@' . $parts[1];
	}

	public static function setSecureCookie(string $name, string $value, int $ttl): void
	{
		$secure = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (defined('RX_SSL') && RX_SSL);
		setcookie($name, $value, [
			'expires' => $ttl > 0 ? (time() + $ttl) : (time() - 3600),
			'path' => '/',
			'secure' => $secure,
			'httponly' => true,
			'samesite' => 'Lax',
		]);
		if ($ttl > 0)
		{
			$_COOKIE[$name] = $value;
		}
		else
		{
			unset($_COOKIE[$name]);
		}
	}

	public static function getRawDeviceToken(): string
	{
		return trim((string)($_COOKIE[self::DEVICE_COOKIE] ?? ''));
	}

	public static function getRawPendingToken(): string
	{
		return trim((string)($_COOKIE[self::PENDING_COOKIE] ?? ''));
	}

	public function getMemberDevices(int $member_srl): array
	{
		self::ensureTables();
		$args = new stdClass();
		$args->member_srl = $member_srl;
		$out = executeQueryArray('deviceauth.getDevicesByMember', $args);
		return $out->toBool() && !empty($out->data) ? $out->data : [];
	}

	public function getDeviceBySrl(int $member_srl, int $device_srl): ?object
	{
		self::ensureTables();
		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->device_srl = $device_srl;
		$out = executeQuery('deviceauth.getDeviceBySrl', $args);
		return ($out->toBool() && !empty($out->data->device_srl)) ? $out->data : null;
	}

	public function getCurrentTrustedDevice(int $member_srl, bool $allow_session_cache = false): ?object
	{
		$raw = self::getRawDeviceToken();
		if ($raw === '' || strlen($raw) < 32)
		{
			unset($_SESSION['rx_da_trusted_cache']);
			return null;
		}
		$token_hash = self::hashToken($raw);

		if ($allow_session_cache && isset($_SESSION['rx_da_trusted_cache']) && is_array($_SESSION['rx_da_trusted_cache']))
		{
			$ver = $this->getStatusVersion($member_srl);
			$cache = $_SESSION['rx_da_trusted_cache'];
			if (
				$ver > 1
				&& (int)($cache['m'] ?? 0) === $member_srl
				&& hash_equals((string)($cache['h'] ?? ''), $token_hash)
				&& (int)($cache['v'] ?? 0) === $ver
				&& !empty($cache['device_srl'])
			)
			{
				return (object)[
					'device_srl' => (int)$cache['device_srl'],
					'member_srl' => $member_srl,
					'is_primary' => (string)($cache['is_primary'] ?? 'N'),
				];
			}
		}

		self::ensureTables();
		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->token_hash = $token_hash;
		$out = executeQuery('deviceauth.getDeviceByToken', $args);
		if ($out->toBool() && !empty($out->data->device_srl))
		{
			$this->ensureStatusFlagFile($member_srl);
			$ver = $this->getStatusVersion($member_srl);
			if ($ver > 1)
			{
				$_SESSION['rx_da_trusted_cache'] = [
					'm' => $member_srl,
					'h' => $token_hash,
					'v' => $ver,
					'device_srl' => (int)$out->data->device_srl,
					'is_primary' => (string)$out->data->is_primary,
				];
			}
			return $out->data;
		}
		unset($_SESSION['rx_da_trusted_cache']);
		return null;
	}

	public function registerCurrentDevice(int $member_srl, bool $is_primary = false): object
	{
		self::ensureTables();
		if ($is_primary)
		{
			$clr = new stdClass();
			$clr->member_srl = $member_srl;
			executeQuery('deviceauth.clearPrimaryByMember', $clr);
		}

		$raw = bin2hex(random_bytes(32));
		$ua = mb_substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 240, 'UTF-8');
		$ip = defined('RX_CLIENT_IP') ? \RX_CLIENT_IP : (string)($_SERVER['REMOTE_ADDR'] ?? '');

		$ins = new stdClass();
		$ins->device_srl = getNextSequence();
		$ins->member_srl = $member_srl;
		$ins->token_hash = self::hashToken($raw);
		$ins->device_name = self::parseDeviceName($ua);
		$ins->user_agent = $ua;
		$ins->ipaddress = $ip;
		$ins->is_primary = $is_primary ? 'Y' : 'N';
		executeQuery('deviceauth.insertDevice', $ins);

		self::setSecureCookie(self::DEVICE_COOKIE, $raw, 86400 * 365);
		$this->syncStatusFlag($member_srl, true);
		return $ins;
	}

	public function promotePrimaryDevice(int $member_srl, int $device_srl): bool
	{
		$target = $this->getDeviceBySrl($member_srl, $device_srl);
		if (!$target)
		{
			return false;
		}
		$clr = new stdClass();
		$clr->member_srl = $member_srl;
		executeQuery('deviceauth.clearPrimaryByMember', $clr);

		$upd = new stdClass();
		$upd->member_srl = $member_srl;
		$upd->device_srl = $device_srl;
		$upd->is_primary = 'Y';
		executeQuery('deviceauth.updateDevicePrimary', $upd);
		$this->syncStatusFlag($member_srl, true);
		return true;
	}

	public function ensurePrimaryExists(int $member_srl): void
	{
		$devices = $this->getMemberDevices($member_srl);
		if (empty($devices))
		{
			return;
		}
		foreach ($devices as $d)
		{
			if ($d->is_primary === 'Y')
			{
				return;
			}
		}
		// Promote the first (most recent / oldest) remaining trusted device to primary
		$this->promotePrimaryDevice($member_srl, (int)$devices[0]->device_srl);
	}

	public function touchDevice(int $device_srl): void
	{
		$upd = new stdClass();
		$upd->device_srl = $device_srl;
		$upd->ipaddress = defined('RX_CLIENT_IP') ? \RX_CLIENT_IP : (string)($_SERVER['REMOTE_ADDR'] ?? '');
		$upd->user_agent = mb_substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 240, 'UTF-8');
		executeQuery('deviceauth.updateDeviceSeen', $upd);
	}

	public function generateRecoveryCodes(int $member_srl, int $count = 8): array
	{
		self::ensureTables();
		$del = new stdClass();
		$del->member_srl = $member_srl;
		executeQuery('deviceauth.deleteRecoveryCodesByMember', $del);

		$alphabet = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
		$max_idx = strlen($alphabet) - 1;
		$plain_codes = [];

		for ($i = 0; $i < $count; $i++)
		{
			$raw = '';
			for ($j = 0; $j < 8; $j++)
			{
				$raw .= $alphabet[random_int(0, $max_idx)];
			}
			$formatted = substr($raw, 0, 4) . '-' . substr($raw, 4, 4);
			$plain_codes[] = $formatted;

			$ins = new stdClass();
			$ins->code_srl = getNextSequence();
			$ins->member_srl = $member_srl;
			$ins->code_hash = self::hashRecoveryCode($member_srl, $raw);
			$ins->is_used = 'N';
			executeQuery('deviceauth.insertRecoveryCode', $ins);
		}

		return $plain_codes;
	}

	public function countUnusedRecoveryCodes(int $member_srl): int
	{
		self::ensureTables();
		$args = new stdClass();
		$args->member_srl = $member_srl;
		$out = executeQueryArray('deviceauth.getRecoveryCodesByMember', $args);
		return ($out->toBool() && !empty($out->data)) ? count($out->data) : 0;
	}

	public function consumeRecoveryCode(int $member_srl, string $input): bool
	{
		$normalized = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $input));
		if (strlen($normalized) < 8)
		{
			return false;
		}
		self::ensureTables();
		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->code_hash = self::hashRecoveryCode($member_srl, $normalized);
		$out = executeQuery('deviceauth.getUnusedRecoveryCodeByHash', $args);
		if (!$out->toBool() || empty($out->data->code_srl))
		{
			return false;
		}
		$upd = new stdClass();
		$upd->code_srl = (int)$out->data->code_srl;
		executeQuery('deviceauth.markRecoveryCodeUsed', $upd);
		return true;
	}

	public function createPendingRequest(int $member_srl, bool $keep_signed, string $return_url): object
	{
		self::ensureTables();
		$raw = bin2hex(random_bytes(32));
		$code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
		$ua = mb_substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 240, 'UTF-8');
		$ip = defined('RX_CLIENT_IP') ? \RX_CLIENT_IP : (string)($_SERVER['REMOTE_ADDR'] ?? '');

		$ins = new stdClass();
		$ins->request_srl = getNextSequence();
		$ins->member_srl = $member_srl;
		$ins->request_token_hash = self::hashToken($raw);
		$ins->verify_code = $code;
		$ins->device_name = self::parseDeviceName($ua);
		$ins->user_agent = $ua;
		$ins->ipaddress = $ip;
		$ins->keep_signed = $keep_signed ? 'Y' : 'N';
		$ins->return_url = mb_substr($return_url, 0, 240, 'UTF-8');
		$ins->status = 'pending';
		$ins->remember_device = 'Y';
		$ins->approved_by_device_srl = 0;
		$ins->expires_at = time() + self::REQUEST_TTL;
		executeQuery('deviceauth.insertRequest', $ins);

		self::setSecureCookie(self::PENDING_COOKIE, $raw, self::REQUEST_TTL + 60);
		$this->syncStatusFlag($member_srl, false);
		return $ins;
	}

	public function getCurrentPendingRequest(): ?object
	{
		$raw = self::getRawPendingToken();
		if ($raw === '' || strlen($raw) < 32)
		{
			return null;
		}
		self::ensureTables();
		$args = new stdClass();
		$args->request_token_hash = self::hashToken($raw);
		$out = executeQuery('deviceauth.getRequestByToken', $args);
		if ($out->toBool() && !empty($out->data->request_srl))
		{
			return $out->data;
		}
		return null;
	}

	public function getPendingRequestsForMember(int $member_srl): array
	{
		self::ensureTables();
		$args = new stdClass();
		$args->member_srl = $member_srl;
		$args->now_ts = time();
		$out = executeQueryArray('deviceauth.getPendingRequestsByMember', $args);
		$rows = [];
		foreach ($out->data ?: [] as $r)
		{
			$rows[] = [
				'request_srl' => (int)$r->request_srl,
				'verify_code' => substr((string)$r->verify_code, 0, 3) . ' ' . substr((string)$r->verify_code, 3, 3),
				'device_name' => (string)$r->device_name,
				'ipaddress' => (string)$r->ipaddress,
				'remaining' => max(0, (int)$r->expires_at - time()),
				'regdate' => zdate($r->regdate, 'Y.m.d H:i:s'),
			];
		}
		return $rows;
	}
}

<?php
/**
 * All settings live in one option, l2slm_settings.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Settings {

	const OPTION = 'l2slm_settings';

	/** @var array|null */
	private static $cache = null;

	/**
	 * Default values. Thresholds are starting values (section 3.7: experimental parameters).
	 */
	public static function defaults() {
		return array(
			'mode'                   => 'observe', // observe | block. Observation by default (section 8).

			// F-01 / F-02 : multi-level counters, window in minutes.
			'window_minutes'         => 15,
			'limit_ip_user'          => 5,   // Same IP + same account: block this pair.
			'limit_ip'               => 20,  // Same IP, any account: block the IP.
			'limit_user'             => 50,  // Same account from many IPs: alert only, never lock (section 3.7).
			'block_minutes'          => 15,  // First block; doubles on each new block, max 24 h.

			// F-05 : lists (one entry per line, IP or CIDR).
			'whitelist'              => array(),
			'blacklist'              => array(),

			// Section 8 : X-Forwarded-For is read only behind a declared proxy.
			'trusted_proxies'        => array(),
			'proxy_header'           => 'HTTP_X_FORWARDED_FOR', // or HTTP_CF_CONNECTING_IP.

			// F-03 / F-04.
			'generic_login_errors'   => 1,
			'block_author_scan'      => 1,
			'hide_rest_users'        => 1,
			'xmlrpc'                 => 'no_multicall', // on | no_multicall | off.

			// F-20.
			'trusted_redirect_hosts' => array(),

			// Section 3.2 thresholds.
			'risk_warning'           => 30,
			'risk_suspect'           => 60,

			// Alerts (section 3.5). Empty = site admin e-mail.
			'alert_email'            => '',
			'alert_on_block'         => 1,
			'alert_on_suspect'       => 1,
			'alert_on_new_admin'     => 1,
			'notify_user_on_close'   => 1, // E-mail to a user whose session someone else closed.
			'notify_new_device'      => 1, // F-23: e-mail to the user, with "this was not me".
			'notify_password_reset'  => 1, // F-22: e-mail to the user after a password reset.

			// F-21: session bound to device + network; strict IP binding off by default.
			'session_protection'     => 1,
			'session_strict_ip'      => 0,

			// Section 3.2: local list of anonymizing networks (VPN, Tor, hosting), IP or CIDR.
			'anonymizer_ranges'      => array(),

			// Section 9: ask L2S Login OTP 2FA for a code when the score reaches this value.
			'otp_on_risk'            => 1,
			'otp_risk_threshold'     => 60,

			// Setup assistant (section 5, screen 10).
			'setup_done'             => 0,

			// Log and privacy (sections 4 and 8).
			'retention_days'         => 90,
			'anonymize_ip'           => 0,
			'keep_data'              => 0,
		);
	}

	public static function all() {
		if ( null === self::$cache ) {
			$stored      = get_option( self::OPTION, array() );
			self::$cache = wp_parse_args( is_array( $stored ) ? $stored : array(), self::defaults() );
		}
		return self::$cache;
	}

	public static function get( $key ) {
		$all = self::all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	public static function flush_cache() {
		self::$cache = null;
	}

	/**
	 * Longest log retention allowed, in days.
	 *
	 * The free plugin keeps the log up to 90 days. The Pro add-on raises this
	 * limit (up to 365 days) with the l2slm_retention_max_days filter.
	 *
	 * @return int
	 */
	public static function retention_max() {
		$max = (int) apply_filters( 'l2slm_retention_max_days', 90 );
		return max( 7, min( 365, $max ) );
	}

	/**
	 * Retention in days, within 7 and retention_max().
	 *
	 * A value saved while the Pro add-on was active is brought back to the
	 * current limit if the add-on is removed.
	 *
	 * @return int
	 */
	public static function retention_days() {
		return max( 7, min( self::retention_max(), (int) self::get( 'retention_days' ) ) );
	}

	public static function is_blocking() {
		return 'block' === self::get( 'mode' );
	}

	public static function alert_email() {
		$email = (string) self::get( 'alert_email' );
		return is_email( $email ) ? $email : (string) get_option( 'admin_email' );
	}

	/**
	 * Cleans values posted from the settings screen.
	 *
	 * @param array $input Raw values.
	 * @return array
	 */
	public static function sanitize( $input ) {
		$d   = self::defaults();
		$out = self::all();
		if ( ! is_array( $input ) ) {
			return $out;
		}

		$out['mode']   = ( isset( $input['mode'] ) && 'block' === $input['mode'] ) ? 'block' : 'observe';
		$out['xmlrpc'] = ( isset( $input['xmlrpc'] ) && in_array( $input['xmlrpc'], array( 'on', 'no_multicall', 'off' ), true ) ) ? $input['xmlrpc'] : $d['xmlrpc'];

		$ints = array(
			'window_minutes' => array( 1, 1440 ),
			'limit_ip_user'  => array( 2, 1000 ),
			'limit_ip'       => array( 2, 10000 ),
			'limit_user'     => array( 2, 100000 ),
			'block_minutes'  => array( 1, 1440 ),
			'risk_warning'   => array( 1, 99 ),
			'risk_suspect'   => array( 2, 100 ),
			'otp_risk_threshold' => array( 1, 100 ),
			'retention_days' => array( 7, self::retention_max() ),
		);
		foreach ( $ints as $key => $range ) {
			if ( isset( $input[ $key ] ) ) {
				$out[ $key ] = max( $range[0], min( $range[1], (int) $input[ $key ] ) );
			}
		}
		if ( $out['risk_suspect'] <= $out['risk_warning'] ) {
			$out['risk_suspect'] = min( 100, $out['risk_warning'] + 1 );
		}

		$bools = array( 'generic_login_errors', 'block_author_scan', 'hide_rest_users', 'alert_on_block', 'alert_on_suspect', 'alert_on_new_admin', 'notify_user_on_close', 'notify_new_device', 'notify_password_reset', 'session_protection', 'session_strict_ip', 'otp_on_risk', 'anonymize_ip', 'keep_data' );
		foreach ( $bools as $key ) {
			$out[ $key ] = empty( $input[ $key ] ) ? 0 : 1;
		}

		foreach ( array( 'whitelist', 'blacklist', 'trusted_proxies', 'anonymizer_ranges' ) as $key ) {
			if ( isset( $input[ $key ] ) ) {
				$out[ $key ] = L2SLM_IP::clean_list( $input[ $key ] );
			}
		}

		if ( isset( $input['trusted_redirect_hosts'] ) ) {
			$hosts = is_array( $input['trusted_redirect_hosts'] ) ? $input['trusted_redirect_hosts'] : preg_split( '/[\r\n,]+/', (string) $input['trusted_redirect_hosts'] );
			$clean = array();
			foreach ( $hosts as $host ) {
				$host = strtolower( trim( $host ) );
				$host = preg_replace( '#^https?://#', '', $host );
				$host = preg_replace( '#[/:].*$#', '', $host );
				if ( '' !== $host && preg_match( '/^[a-z0-9.-]+$/', $host ) ) {
					$clean[] = $host;
				}
			}
			$out['trusted_redirect_hosts'] = array_values( array_unique( $clean ) );
		}

		if ( isset( $input['setup_done'] ) ) {
			$out['setup_done'] = empty( $input['setup_done'] ) ? 0 : 1;
		}

		$out['proxy_header'] = ( isset( $input['proxy_header'] ) && 'HTTP_CF_CONNECTING_IP' === $input['proxy_header'] ) ? 'HTTP_CF_CONNECTING_IP' : 'HTTP_X_FORWARDED_FOR';
		$out['alert_email']  = isset( $input['alert_email'] ) ? sanitize_email( $input['alert_email'] ) : '';

		self::$cache = null;
		return $out;
	}
}

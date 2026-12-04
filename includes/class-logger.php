<?php
/**
 * Login log (section 4): buffered writes at the end of the request, reads for the admin screens.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Logger {

	/** Event types. */
	const LOGIN_SUCCESS    = 'login_success';
	const LOGIN_FAILED     = 'login_failed';
	const LOGIN_BLOCKED    = 'login_blocked';
	const LOGOUT           = 'logout';
	const RESET_REQUESTED  = 'password_reset_requested';
	const RESET_DONE       = 'password_reset_done';
	const USER_REGISTERED  = 'user_registered';
	const ROLE_CHANGED     = 'role_changed';
	const APP_PASSWORD_OK  = 'app_password_used';
	const APP_PASSWORD_BAD = 'app_password_failed';
	const COOKIE_BAD       = 'cookie_invalid';
	const BLOCK_ADDED      = 'block_added';
	const BLOCK_REMOVED    = 'block_removed';
	const USER_SCAN        = 'user_enumeration';
	const REDIRECT_REFUSED = 'redirect_refused';
	const SETTINGS_CHANGED = 'settings_changed';
	const MONITOR_DISABLED  = 'monitor_deactivated';
	const OTP              = 'otp';
	const SESSION_REVOKED  = 'session_revoked';
	const SESSION_REUSED   = 'session_revoked_used';
	const SESSION_HIJACK   = 'session_hijack';
	const SESSION_DEVICE   = 'session_device_changed';
	const NEW_DEVICE_MAIL  = 'new_device_notice';
	const NOT_ME           = 'not_me';
	const HOST_MISMATCH    = 'host_mismatch';
	const OTP_REQUIRED     = 'otp_required';

	/** Results. */
	const OK      = 'success';
	const FAIL    = 'failure';
	const BLOCKED = 'blocked';
	const INFO    = 'info';

	/** @var array[] */
	private static $buffer = array();

	/** @var bool */
	private static $hooked = false;

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'l2slm_events';
	}

	/**
	 * Queues one event. Missing fields are filled from the current request.
	 *
	 * @param array $event Event fields (section 7, table events).
	 */
	public static function log( array $event ) {
		$ip = isset( $event['ip'] ) ? (string) $event['ip'] : L2SLM_IP::client();

		$geo = L2SLM_Geo::lookup( $ip );
		$ua  = self::user_agent();

		$row = array(
			'created_at'    => gmdate( 'Y-m-d H:i:s' ),
			'event_type'    => substr( (string) ( $event['event_type'] ?? 'unknown' ), 0, 40 ),
			'result'        => substr( (string) ( $event['result'] ?? self::INFO ), 0, 12 ),
			'user_id'       => (int) ( $event['user_id'] ?? 0 ),
			'login_entered' => self::clean_login( $event['login_entered'] ?? '', (int) ( $event['user_id'] ?? 0 ) ),
			'ip'            => L2SLM_IP::for_storage( $ip ),
			'country'       => $geo['country'],
			'city'          => $geo['city'],
			'device_label'  => self::device_label( $ua ),
			'user_agent'    => substr( $ua, 0, 255 ),
			'entry_point'   => substr( (string) ( $event['entry_point'] ?? self::entry_point() ), 0, 20 ),
			'auth_method'   => substr( (string) ( $event['auth_method'] ?? '' ), 0, 20 ),
			'risk_score'    => isset( $event['risk_score'] ) ? max( 0, min( 100, (int) $event['risk_score'] ) ) : null,
			'signals'       => isset( $event['signals'] ) ? wp_json_encode( $event['signals'] ) : null,
			'rule_id'       => substr( (string) ( $event['rule_id'] ?? '' ), 0, 40 ),
			'action'        => substr( (string) ( $event['action'] ?? '' ), 0, 40 ),
			'session_hash'  => isset( $event['session_token'] ) && '' !== $event['session_token'] ? hash( 'sha256', (string) $event['session_token'] ) : '',
			'details'       => isset( $event['details'] ) ? substr( (string) $event['details'], 0, 255 ) : '',
		);

		self::$buffer[] = $row;

		if ( ! self::$hooked ) {
			self::$hooked = true;
			add_action( 'shutdown', array( __CLASS__, 'flush' ), 1 );
		}
	}

	/** Writes the queued events. Also called directly before wp_die() / exit when needed. */
	public static function flush() {
		global $wpdb;
		if ( ! self::$buffer ) {
			return;
		}
		$rows         = self::$buffer;
		self::$buffer = array();
		foreach ( $rows as $row ) {
			$wpdb->insert( self::table(), $row ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- custom table, write only.
		}
	}

	/**
	 * Section 7: the login typed is kept as is only when it matches a real account;
	 * otherwise it is truncated, because a user may have typed a password in this field.
	 */
	private static function clean_login( $login, $user_id ) {
		$login = sanitize_text_field( (string) $login );
		if ( '' === $login ) {
			return '';
		}
		if ( $user_id > 0 ) {
			return substr( $login, 0, 60 );
		}
		$visible = function_exists( 'mb_substr' ) ? mb_substr( $login, 0, 3 ) : substr( $login, 0, 3 );
		return $visible . '… (unknown)';
	}

	public static function user_agent() {
		return isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';
	}

	/** Short "Browser / System" label from the User-Agent. Untrusted text: escaped at display. */
	public static function device_label( $ua ) {
		if ( '' === $ua ) {
			return '(empty)';
		}
		$browsers = array(
			'Edg/'     => 'Edge',
			'OPR/'     => 'Opera',
			'Firefox/' => 'Firefox',
			'Chrome/'  => 'Chrome',
			'Safari/'  => 'Safari',
			'curl/'    => 'curl',
			'python'   => 'Python',
			'Wget'     => 'Wget',
		);
		$systems  = array(
			'Windows'  => 'Windows',
			'Android'  => 'Android',
			'iPhone'   => 'iOS',
			'iPad'     => 'iPadOS',
			'Mac OS X' => 'macOS',
			'Linux'    => 'Linux',
		);
		$browser  = 'Other';
		foreach ( $browsers as $needle => $name ) {
			if ( false !== stripos( $ua, $needle ) ) {
				$browser = $name;
				break;
			}
		}
		$system = '';
		foreach ( $systems as $needle => $name ) {
			if ( false !== stripos( $ua, $needle ) ) {
				$system = $name;
				break;
			}
		}
		return '' === $system ? $browser : $browser . ' / ' . $system;
	}

	/** Entry point of the current request (section 4). */
	public static function entry_point() {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}
		if ( self::is_rest_request() ) {
			return 'rest';
		}
		if ( wp_doing_ajax() ) {
			return 'admin-ajax';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- only detects the form, nothing is processed.
		if ( isset( $_POST['woocommerce-login-nonce'] ) ) {
			return 'woocommerce';
		}
		if ( isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] ) {
			return 'wp-login';
		}
		return 'other';
	}

	/** REST detection that also works before REST_REQUEST is defined (application passwords). */
	public static function is_rest_request() {
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return true;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['rest_route'] ) ) {
			return true;
		}
		$uri    = isset( $_SERVER['REQUEST_URI'] ) ? esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '';
		$prefix = '/' . trim( rest_get_url_prefix(), '/' ) . '/';
		return '' !== $uri && false !== strpos( $uri, $prefix );
	}

	/**
	 * Reads the log for the admin screens. All filters are prepared.
	 *
	 * @param array $filters type, result, user, ip, entry_point, min_score, from, to.
	 * @param int   $per_page Rows per page.
	 * @param int   $page     Page number (1-based).
	 * @return array{rows:array,total:int}
	 */
	public static function query( array $filters, $per_page = 50, $page = 1 ) {
		global $wpdb;
		list( $where, $args ) = self::where( $filters );

		$table  = self::table();
		$offset = max( 0, ( (int) $page - 1 ) * (int) $per_page );

		/*
		 * $where only holds fixed SQL fragments with %s / %d placeholders built in where();
		 * every value goes through $wpdb->prepare(). The first fragment is "1 = %d", so there is
		 * always at least one placeholder.
		 */
		// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- see above: $where only holds fixed fragments; custom table.
		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE {$where}", array_merge( array( $table ), $args ) ) );
		$rows  = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE {$where} ORDER BY id DESC LIMIT %d OFFSET %d", array_merge( array( $table ), $args, array( (int) $per_page, $offset ) ) ), ARRAY_A );
		// phpcs:enable

		return array(
			'rows'  => $rows ? $rows : array(),
			'total' => $total,
		);
	}

	private static function where( array $f ) {
		$where = array( '1 = %d' );
		$args  = array( 1 );

		if ( ! empty( $f['type'] ) ) {
			$where[] = 'event_type = %s';
			$args[]  = $f['type'];
		}
		if ( ! empty( $f['result'] ) ) {
			$where[] = 'result = %s';
			$args[]  = $f['result'];
		}
		if ( ! empty( $f['entry_point'] ) ) {
			$where[] = 'entry_point = %s';
			$args[]  = $f['entry_point'];
		}
		if ( ! empty( $f['user'] ) ) {
			$user = get_user_by( 'login', $f['user'] );
			if ( ! $user ) {
				$user = get_user_by( 'email', $f['user'] );
			}
			$where[] = 'user_id = %d';
			$args[]  = $user ? (int) $user->ID : -1;
		}
		if ( ! empty( $f['ip'] ) ) {
			$ip      = L2SLM_IP::normalize( $f['ip'] );
			$where[] = 'ip = %s';
			$args[]  = '' === $ip ? '-' : inet_pton( $ip );
		}
		if ( isset( $f['min_score'] ) && '' !== $f['min_score'] ) {
			$where[] = 'risk_score >= %d';
			$args[]  = (int) $f['min_score'];
		}
		if ( ! empty( $f['from'] ) ) {
			$where[] = 'created_at >= %s';
			$args[]  = $f['from'];
		}
		if ( ! empty( $f['to'] ) ) {
			$where[] = 'created_at <= %s';
			$args[]  = $f['to'];
		}
		return array( implode( ' AND ', $where ), $args );
	}

	/** Counts per result over the last $hours hours (dashboard cards). */
	public static function counts_since( $hours ) {
		global $wpdb;
		$table = self::table();
		$since = gmdate( 'Y-m-d H:i:s', time() - (int) $hours * HOUR_IN_SECONDS );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT event_type, result, COUNT(*) AS n FROM %i WHERE created_at >= %s GROUP BY event_type, result", $table, $since ), ARRAY_A );

		$out = array(
			'success'    => 0,
			'failure'    => 0,
			'blocked'    => 0,
			'suspicious' => 0,
		);
		foreach ( (array) $rows as $r ) {
			if ( self::LOGIN_SUCCESS === $r['event_type'] ) {
				$out['success'] += (int) $r['n'];
			} elseif ( in_array( $r['event_type'], array( self::LOGIN_FAILED, self::APP_PASSWORD_BAD ), true ) ) {
				$out['failure'] += (int) $r['n'];
			} elseif ( self::LOGIN_BLOCKED === $r['event_type'] ) {
				$out['blocked'] += (int) $r['n'];
			}
		}
		$suspect = (int) L2SLM_Settings::get( 'risk_suspect' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$out['suspicious'] = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE created_at >= %s AND event_type = %s AND risk_score >= %d", $table, $since, self::LOGIN_SUCCESS, $suspect ) );
		return $out;
	}

	/** Daily purge (section 4): events older than the retention period. */
	public static function purge() {
		global $wpdb;
		$days  = L2SLM_Settings::retention_days();
		$limit = gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
		$table = self::table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE created_at < %s", $table, $limit ) );
	}
}

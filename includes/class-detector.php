<?php
/**
 * Detection (F-01, F-02, section 3.7): multi-level counters and signals.
 * The detector never blocks by itself; it returns findings to the rules engine.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Detector {

	public static function attempts_table() {
		global $wpdb;
		return $wpdb->prefix . 'l2slm_attempts';
	}

	public static function devices_table() {
		global $wpdb;
		return $wpdb->prefix . 'l2slm_devices';
	}

	/** Counter keys: hashed so no raw login is stored in the attempts table. */
	public static function keys( $ip, $login ) {
		$login = strtolower( trim( (string) $login ) );
		$keys  = array( 'ip' => 'ip|' . $ip );
		if ( '' !== $login ) {
			$keys['user']    = 'user|' . $login;
			$keys['ip_user'] = 'ipu|' . $ip . '|' . $login;
		}
		return array_map(
			static function ( $k ) {
				return hash( 'sha256', wp_salt( 'auth' ) . $k );
			},
			$keys
		);
	}

	/**
	 * Records one failure and returns the new counters. Atomic in the database:
	 * the window restarts when it has expired.
	 *
	 * @return array level => count.
	 */
	public static function record_failure( $ip, $login ) {
		global $wpdb;
		$table  = self::attempts_table();
		$now    = time();
		$start  = $now - (int) L2SLM_Settings::get( 'window_minutes' ) * MINUTE_IN_SECONDS;
		$counts = array();

		foreach ( self::keys( $ip, $login ) as $level => $key ) {
			// MySQL evaluates assignments left to right: `count` reads the old window_start.
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->query( $wpdb->prepare( "INSERT INTO %i (attempt_key, count, window_start) VALUES (%s, 1, %d) ON DUPLICATE KEY UPDATE count = IF(window_start < %d, 1, count + 1), window_start = IF(window_start < %d, %d, window_start)", $table, $key, $now, $start, $start, $now ) );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$counts[ $level ] = (int) $wpdb->get_var( $wpdb->prepare( "SELECT count FROM %i WHERE attempt_key = %s", $table, $key ) );
		}
		return $counts;
	}

	/** Current failures in the window, without incrementing. */
	public static function current_failures( $ip, $login = '' ) {
		global $wpdb;
		$table  = self::attempts_table();
		$start  = time() - (int) L2SLM_Settings::get( 'window_minutes' ) * MINUTE_IN_SECONDS;
		$counts = array();
		foreach ( self::keys( $ip, $login ) as $level => $key ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$counts[ $level ] = (int) $wpdb->get_var( $wpdb->prepare( "SELECT count FROM %i WHERE attempt_key = %s AND window_start >= %d", $table, $key, $start ) );
		}
		return $counts;
	}

	/** After a successful login the pair IP + account starts again from zero. */
	public static function reset_pair( $ip, $login ) {
		global $wpdb;
		$keys = self::keys( $ip, $login );
		if ( isset( $keys['ip_user'] ) ) {
			$wpdb->delete( self::attempts_table(), array( 'attempt_key' => $keys['ip_user'] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
	}

	/**
	 * Which limits are reached (F-01, F-02). The account level alone never locks the
	 * account: an attacker must not be able to lock out an administrator (section 3.7).
	 *
	 * @param array $counts From record_failure().
	 * @return string[] Reached levels among ip_user, ip, user.
	 */
	public static function limits_reached( array $counts ) {
		$reached = array();
		$map     = array(
			'ip_user' => 'limit_ip_user',
			'ip'      => 'limit_ip',
			'user'    => 'limit_user',
		);
		foreach ( $map as $level => $setting ) {
			if ( isset( $counts[ $level ] ) && $counts[ $level ] >= (int) L2SLM_Settings::get( $setting ) ) {
				$reached[] = $level;
			}
		}
		return $reached;
	}

	/**
	 * Signals of a login (section 3.2), before or after the password check. Location signals
	 * need geolocation and are added by the Pro module through l2slm_login_signals.
	 *
	 * @return string[]
	 */
	public static function login_signals( WP_User $user, $ip ) {
		$signals = array();

		$device = self::device_hash();
		if ( ! self::known_device( $user->ID, $device ) ) {
			// The very first login of an account has no history: it is not a "new device".
			if ( self::has_devices( $user->ID ) ) {
				$signals[] = 'new_device';
			}
		}

		$failures = self::current_failures( $ip, $user->user_login );
		if ( ! empty( $failures['ip_user'] ) ) {
			$signals[] = 'success_after_fail';
		} elseif ( ! empty( $failures['ip'] ) ) {
			$signals[] = 'ip_failed_before';
		}

		if ( self::is_anonymizer( $ip ) ) {
			$signals[] = 'anonymizer';
		}

		if ( self::is_unusual_hour( $user->ID ) ) {
			$signals[] = 'unusual_hour';
		}

		// Location signals (new_country, impossible_travel, simultaneous) need geolocation:
		// they belong to the Pro module, which adds them through the filter below.

		/**
		 * @param string[] $signals Triggered signals.
		 * @param WP_User  $user    User.
		 * @param string   $ip      Client IP.
		 */
		return apply_filters( 'l2slm_login_signals', $signals, $user, $ip );
	}

	/** Anonymizing network (VPN, Tor, hosting): local list of ranges entered by the administrator. */
	public static function is_anonymizer( $ip ) {
		$ranges = (array) L2SLM_Settings::get( 'anonymizer_ranges' );
		return $ranges && L2SLM_IP::in_list( $ip, $ranges );
	}

	const HOURS_LEARNING = 10; // Successful logins needed before the habits count.
	const HOURS_DAYS     = 90; // History taken into account.

	/**
	 * Unusual hour: after a learning period, a login at an hour never seen for this user, one
	 * hour of margin on each side. Hours in the time zone of the site.
	 */
	public static function is_unusual_hour( $user_id ) {
		global $wpdb;
		$table = L2SLM_Logger::table();
		$since = gmdate( 'Y-m-d H:i:s', time() - self::HOURS_DAYS * DAY_IN_SECONDS );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = $wpdb->get_col( $wpdb->prepare( "SELECT created_at FROM %i WHERE user_id = %d AND event_type = %s AND created_at >= %s ORDER BY id DESC LIMIT 500", $table, $user_id, L2SLM_Logger::LOGIN_SUCCESS, $since ) );
		$hours = array();
		foreach ( (array) $rows as $utc ) {
			$hours[] = (int) wp_date( 'G', strtotime( $utc . ' UTC' ) );
		}
		return self::hour_is_unusual( $hours, (int) wp_date( 'G' ) );
	}

	/**
	 * Pure rule, easy to test.
	 *
	 * @param int[] $hours Hours (0-23) of the past successful logins.
	 * @param int   $now   Current hour (0-23).
	 */
	public static function hour_is_unusual( array $hours, $now ) {
		if ( count( $hours ) < self::HOURS_LEARNING ) {
			return false;
		}
		$seen = array_flip( $hours );
		foreach ( array( $now - 1, $now, $now + 1 ) as $h ) {
			if ( isset( $seen[ ( $h + 24 ) % 24 ] ) ) {
				return false;
			}
		}
		return true;
	}

	/** Device = browser + system (not the full User-Agent, which changes on every update). */
	public static function device_hash() {
		return hash( 'sha256', L2SLM_Logger::device_label( L2SLM_Logger::user_agent() ) );
	}

	public static function known_device( $user_id, $hash ) {
		global $wpdb;
		$table = self::devices_table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM %i WHERE user_id = %d AND device_hash = %s", $table, $user_id, $hash ) );
	}

	public static function has_devices( $user_id ) {
		global $wpdb;
		$table = self::devices_table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT 1 FROM %i WHERE user_id = %d LIMIT 1", $table, $user_id ) );
	}

	public static function remember_device( $user_id, $country = '' ) {
		global $wpdb;
		$table = self::devices_table();
		$now   = gmdate( 'Y-m-d H:i:s' );
		$label = L2SLM_Logger::device_label( L2SLM_Logger::user_agent() );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "INSERT INTO %i (user_id, device_hash, label, country, first_seen, last_seen, trusted) VALUES (%d, %s, %s, %s, %s, %s, 0) ON DUPLICATE KEY UPDATE last_seen = VALUES(last_seen), country = VALUES(country)", $table, $user_id, self::device_hash(), $label, $country, $now, $now ) );
	}

	/** Old counters are useless after the window: purged daily. */
	public static function purge() {
		global $wpdb;
		$table = self::attempts_table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE window_start < %d", $table, time() - DAY_IN_SECONDS ) );
	}
}

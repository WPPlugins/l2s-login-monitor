<?php
/**
 * Active sessions (section 5, screens 3 and 8): list, last activity, closing.
 *
 * WordPress keeps sessions in the user meta "session_tokens", keyed by the SHA-256 of the
 * token (the verifier). Login Monitor adds its own keys to each session (last activity, last IP).
 *
 * Rules decided for L2S Login Monitor:
 *   - an administrator can close the sessions of any user, except those of another administrator;
 *   - every user can close his own other sessions; nobody closes his current session from a list;
 *   - the user is told by e-mail when someone else closes his session (setting, on by default).
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Sessions {

	const ACTIVITY_EVERY = 300;              // Last activity written at most every 5 minutes.
	const REVOKED_META   = 'l2slm_revoked';
	const REVOKED_KEEP   = 14 * DAY_IN_SECONDS; // Longest WordPress session ("remember me").
	const MAX_USERS      = 2000;             // Users scanned for the list.

	public static function init() {
		add_action( 'auth_cookie_valid', array( __CLASS__, 'touch' ), 10, 2 );
	}

	/** Verifier of a token, as WordPress computes it. */
	public static function verifier( $token ) {
		return hash( 'sha256', (string) $token );
	}

	/** Verifier of the session of the current request, or ''. */
	public static function current_verifier() {
		$token = wp_get_session_token();
		return '' === $token ? '' : self::verifier( $token );
	}

	/**
	 * Records the last activity of the session, throttled.
	 *
	 * @param array   $cookie_elements Parsed auth cookie.
	 * @param WP_User $user            User.
	 */
	public static function touch( $cookie_elements, $user ) {
		static $done = false;
		if ( $done || ! $user instanceof WP_User || empty( $cookie_elements['token'] ) ) {
			return;
		}
		$done    = true;
		$manager = WP_Session_Tokens::get_instance( $user->ID );
		$session = $manager->get( $cookie_elements['token'] );
		if ( ! is_array( $session ) ) {
			return;
		}
		$last = isset( $session['l2slm_last'] ) ? (int) $session['l2slm_last'] : 0;
		if ( time() - $last < self::ACTIVITY_EVERY ) {
			return;
		}
		$session['l2slm_last']    = time();
		$session['l2slm_last_ip'] = L2SLM_IP::client();
		$manager->update( $cookie_elements['token'], $session );
	}

	/**
	 * Active sessions of one user.
	 *
	 * @return array[] verifier, user_id, login, expiration, ip, ua, device, last, last_ip.
	 */
	public static function for_user( $user_id ) {
		$raw  = get_user_meta( (int) $user_id, 'session_tokens', true );
		$rows = array();
		if ( ! is_array( $raw ) ) {
			return $rows;
		}
		$now = time();
		foreach ( $raw as $verifier => $s ) {
			if ( ! is_array( $s ) || ( isset( $s['expiration'] ) && (int) $s['expiration'] < $now ) ) {
				continue;
			}
			$ua     = isset( $s['ua'] ) ? (string) $s['ua'] : '';
			$rows[] = array(
				'verifier'   => (string) $verifier,
				'user_id'    => (int) $user_id,
				'login'      => isset( $s['login'] ) ? (int) $s['login'] : 0,
				'expiration' => isset( $s['expiration'] ) ? (int) $s['expiration'] : 0,
				'ip'         => isset( $s['ip'] ) ? (string) $s['ip'] : '',
				'ua'         => $ua,
				'device'     => L2SLM_Logger::device_label( $ua ),
				'last'       => isset( $s['l2slm_last'] ) ? (int) $s['l2slm_last'] : ( isset( $s['login'] ) ? (int) $s['login'] : 0 ),
				'last_ip'    => isset( $s['l2slm_last_ip'] ) ? (string) $s['l2slm_last_ip'] : '',
			);
		}
		usort(
			$rows,
			static function ( $a, $b ) {
				return $b['last'] - $a['last'];
			}
		);
		return $rows;
	}

	/**
	 * Active sessions of the whole site, most recent activity first.
	 *
	 * @param string $search Login, e-mail or display name (part of).
	 * @return array[]
	 */
	public static function all( $search = '' ) {
		$args = array(
			'meta_key'     => 'session_tokens', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- admin screen only.
			'meta_compare' => 'EXISTS',
			'fields'       => 'ID',
			'number'       => self::MAX_USERS,
		);
		if ( '' !== $search ) {
			$args['search']         = '*' . $search . '*';
			$args['search_columns'] = array( 'user_login', 'user_email', 'display_name' );
		}
		$rows = array();
		foreach ( get_users( $args ) as $user_id ) {
			$rows = array_merge( $rows, self::for_user( (int) $user_id ) );
		}
		usort(
			$rows,
			static function ( $a, $b ) {
				return $b['last'] - $a['last'];
			}
		);
		return $rows;
	}

	public static function count_all() {
		return count( self::all() );
	}

	/**
	 * Can $actor close the sessions of $target? Never a session of another administrator.
	 *
	 * @param WP_User $actor  Who acts.
	 * @param int     $target Target user ID.
	 */
	public static function can_close( WP_User $actor, $target ) {
		$target = (int) $target;
		if ( ! $actor->exists() ) {
			return false;
		}
		if ( $actor->ID === $target ) {
			return true;
		}
		if ( ! user_can( $actor, 'manage_options' ) ) {
			return false;
		}
		$user = get_userdata( $target );
		if ( ! $user ) {
			return false;
		}
		return ! ( in_array( 'administrator', (array) $user->roles, true ) || is_super_admin( $target ) );
	}

	/**
	 * Closes sessions of one user.
	 *
	 * @param int         $user_id  Target.
	 * @param string|null $verifier One session, or null for all.
	 * @param string      $except   Verifier to keep (the actor's current session).
	 * @param string      $by       Who closed: login of the actor, or "WP-CLI".
	 * @return int Number of sessions closed.
	 */
	public static function close( $user_id, $verifier = null, $except = '', $by = '' ) {
		$user_id = (int) $user_id;
		$raw     = get_user_meta( $user_id, 'session_tokens', true );
		if ( ! is_array( $raw ) ) {
			return 0;
		}
		$closed = array();
		foreach ( array_keys( $raw ) as $key ) {
			if ( ( null === $verifier || $key === $verifier ) && $key !== $except ) {
				$closed[ $key ] = $raw[ $key ];
				unset( $raw[ $key ] );
			}
		}
		if ( ! $closed ) {
			return 0;
		}
		if ( $raw ) {
			update_user_meta( $user_id, 'session_tokens', $raw );
		} else {
			delete_user_meta( $user_id, 'session_tokens' );
		}
		self::remember_revoked( $user_id, array_keys( $closed ) );

		$target = get_userdata( $user_id );
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::SESSION_REVOKED,
				'result'     => L2SLM_Logger::INFO,
				'user_id'    => $user_id,
				'action'     => null === $verifier ? 'close_all' : 'close_one',
				'details'    => sprintf( '%d session(s), by %s', count( $closed ), '' !== $by ? $by : '-' ),
			)
		);

		$actor = wp_get_current_user();
		$self  = $actor->exists() && $actor->ID === $user_id;
		if ( ! $self && $target && L2SLM_Settings::get( 'notify_user_on_close' ) ) {
			self::notify( $target, $closed );
		}
		return count( $closed );
	}

	/** Keeps the closed verifiers, so a later use of the old cookie is logged for what it is. */
	public static function remember_revoked( $user_id, array $verifiers ) {
		$list = get_user_meta( $user_id, self::REVOKED_META, true );
		$list = is_array( $list ) ? $list : array();
		$now  = time();
		foreach ( $list as $v => $t ) {
			if ( $now - (int) $t > self::REVOKED_KEEP ) {
				unset( $list[ $v ] );
			}
		}
		foreach ( $verifiers as $v ) {
			$list[ $v ] = $now;
		}
		update_user_meta( $user_id, self::REVOKED_META, $list );
	}

	public static function was_revoked( $user_id, $token ) {
		$list = get_user_meta( (int) $user_id, self::REVOKED_META, true );
		return is_array( $list ) && isset( $list[ self::verifier( $token ) ] );
	}

	/** E-mail to the user whose session was closed, in his own language. */
	private static function notify( WP_User $user, array $closed ) {
		$switched = switch_to_user_locale( $user->ID );
		$first    = reset( $closed );
		$device   = L2SLM_Logger::device_label( isset( $first['ua'] ) ? (string) $first['ua'] : '' );
		$site     = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );

		$subject = sprintf(
			/* translators: %s: site name. */
			__( '[%s] A session on your account was closed', 'l2s-login-monitor' ),
			$site
		);
		$intro = 1 === count( $closed )
			? sprintf(
				/* translators: 1: device, 2: IP address. */
				__( 'An administrator closed one session on your account (device: %1$s, IP address: %2$s).', 'l2s-login-monitor' ),
				$device,
				isset( $first['ip'] ) ? $first['ip'] : '-'
			)
			: sprintf(
				/* translators: %d: number of sessions. */
				__( 'An administrator closed %d sessions on your account.', 'l2s-login-monitor' ),
				count( $closed )
			);
		$body = sprintf( /* translators: %s: user display name. */ __( 'Hello %s,', 'l2s-login-monitor' ), $user->display_name ) . "\n\n"
			. $intro . "\n\n"
			. __( 'You will need to log in again on that device. If you do not know why, change your password and contact the site administrator.', 'l2s-login-monitor' ) . "\n\n"
			. wp_login_url();

		wp_mail( $user->user_email, $subject, $body );

		if ( $switched ) {
			restore_previous_locale();
		}
	}
}

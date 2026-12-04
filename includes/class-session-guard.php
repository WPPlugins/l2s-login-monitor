<?php
/**
 * Session protection (F-21, section 3.7).
 *
 * At login, the session receives a fingerprint: device (browser + system) and network (/24 in
 * IPv4, /48 in IPv6). On each request of a logged-in user the fingerprint is compared:
 *   - device AND network changed: the cookie is being replayed elsewhere (stolen cookie,
 *     reverse-proxy phishing). The session is destroyed, the request is treated as logged out,
 *     the event is logged and an alert is sent;
 *   - network changed only (4G/5G, Wi-Fi, VPN): normal, never an attack on its own;
 *   - device changed only, same network: logged once as a warning, the session is kept.
 * Strict IP binding (network change alone is enough) is an option, off by default.
 * In observation mode nothing is destroyed: the event is logged and the alert is sent.
 *
 * Cost: the session data is already loaded by WordPress for every logged-in request; no query
 * is added for visitors who are not logged in.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Session_Guard {

	/** @var bool The session of this request was destroyed: the request is treated as logged out. */
	private static $kill = false;

	public static function init() {
		// Stores the fingerprint in WordPress session data (wp_usermeta session_tokens).
		add_filter( 'attach_session_information', array( __CLASS__, 'attach' ), 10, 2 );

		if ( L2SLM_Settings::get( 'session_protection' ) ) {
			// Before L2SLM_Sessions::touch (priority 10), which updates the same session.
			add_action( 'auth_cookie_valid', array( __CLASS__, 'check' ), 5, 2 );
			// After the core cookie checks (priorities 10 and 20).
			add_filter( 'determine_current_user', array( __CLASS__, 'enforce' ), 99 );
		}
	}

	/**
	 * @param array $session Session data.
	 * @param int   $user_id User ID.
	 */
	public static function attach( $session, $user_id ) {
		$session['l2slm_device'] = L2SLM_Detector::device_hash();
		$session['l2slm_net']    = self::network( L2SLM_IP::client() );
		return $session;
	}

	/** Network = /24 in IPv4, /48 in IPv6: tolerant to small address changes. */
	public static function network( $ip ) {
		$anon = wp_privacy_anonymize_ip( $ip );
		return hash( 'sha256', wp_salt( 'auth' ) . $anon );
	}

	/**
	 * Pure comparison, easy to test: what does a difference of fingerprint mean?
	 *
	 * @param bool $device_changed Browser or system differs from the login.
	 * @param bool $net_changed    Network differs from the login.
	 * @param bool $strict         Strict IP binding enabled.
	 * @return string '' (nothing), 'device_only' (warning) or the reason of a hijack.
	 */
	public static function verdict( $device_changed, $net_changed, $strict ) {
		if ( $device_changed && $net_changed ) {
			return 'device_and_network';
		}
		if ( $strict && $net_changed ) {
			return 'strict_ip';
		}
		if ( $device_changed ) {
			return 'device_only';
		}
		return '';
	}

	/**
	 * @param array   $cookie_elements Parsed auth cookie.
	 * @param WP_User $user            User.
	 */
	public static function check( $cookie_elements, $user ) {
		static $done = false;
		if ( $done || ! $user instanceof WP_User || empty( $cookie_elements['token'] ) ) {
			return;
		}
		$done = true;

		$token   = (string) $cookie_elements['token'];
		$manager = WP_Session_Tokens::get_instance( $user->ID );
		$session = $manager->get( $token );
		// Sessions opened before Login Monitor was active have no fingerprint: nothing to compare.
		if ( ! is_array( $session ) || empty( $session['l2slm_device'] ) || empty( $session['l2slm_net'] ) ) {
			return;
		}

		$ip = L2SLM_IP::client();
		if ( L2SLM_IP::is_whitelisted( $ip ) ) {
			return;
		}

		$device_changed = ! hash_equals( (string) $session['l2slm_device'], L2SLM_Detector::device_hash() );
		$net_changed    = ! hash_equals( (string) $session['l2slm_net'], self::network( $ip ) );
		$verdict        = self::verdict( $device_changed, $net_changed, (bool) L2SLM_Settings::get( 'session_strict_ip' ) );

		if ( '' === $verdict ) {
			return;
		}

		if ( 'device_only' === $verdict ) {
			if ( empty( $session['l2slm_device_warned'] ) ) {
				$session['l2slm_device_warned'] = 1;
				$manager->update( $token, $session );
				L2SLM_Logger::log(
					array(
						'event_type'    => L2SLM_Logger::SESSION_DEVICE,
						'result'        => L2SLM_Logger::INFO,
						'user_id'       => $user->ID,
						'auth_method'   => 'cookie',
						'session_token' => $token,
						'details'       => 'same network',
					)
				);
			}
			return;
		}

		$blocking = L2SLM_Settings::is_blocking();
		if ( $blocking ) {
			$manager->destroy( $token );
			L2SLM_Sessions::remember_revoked( $user->ID, array( L2SLM_Sessions::verifier( $token ) ) );
			self::$kill = true;
		} else {
			// Observation mode: the session lives on; report it once, not on every page.
			if ( ! empty( $session['l2slm_hijack_seen'] ) ) {
				return;
			}
			$session['l2slm_hijack_seen'] = 1;
			$manager->update( $token, $session );
		}

		L2SLM_Logger::log(
			array(
				'event_type'    => L2SLM_Logger::SESSION_HIJACK,
				'result'        => $blocking ? L2SLM_Logger::BLOCKED : L2SLM_Logger::INFO,
				'user_id'       => $user->ID,
				'auth_method'   => 'cookie',
				'rule_id'       => 'session_' . $verdict,
				'action'        => $blocking ? 'session_revoked' : 'observe_session_revoked',
				'session_token' => $token,
				'details'       => $verdict,
			)
		);

		$login = $user->user_login;
		L2SLM_Alerts::send(
			'session_hijack',
			static function () use ( $blocking, $login, $ip ) {
				return array(
					$blocking
						? sprintf( /* translators: %s: account. */ __( 'Session reused from another device: %s (session closed)', 'l2s-login-monitor' ), $login )
						: sprintf( /* translators: %s: account. */ __( 'Session reused from another device: %s (observation mode, session kept)', 'l2s-login-monitor' ), $login ),
					__( 'The login cookie of this account was used from another device and another network than at login. This is the sign of a stolen cookie or of a phishing page placed in front of the site.', 'l2s-login-monitor' )
					. "\n" . L2SLM_Alerts::request_lines( $ip, $login )
					. "\n\n" . __( 'Ask the user to change their password and check the active sessions.', 'l2s-login-monitor' ),
				);
			},
			'hijack|' . $user->ID
		);
	}

	/**
	 * The destroyed session must not serve the current request either.
	 *
	 * @param int|false $user_id User found by the core cookie checks.
	 */
	public static function enforce( $user_id ) {
		return self::$kill ? false : $user_id;
	}
}

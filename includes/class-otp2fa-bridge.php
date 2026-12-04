<?php
/**
 * Link with L2S Login OTP 2FA (section 9, https://wordpress.org/plugins/l2s-login-otp-2fa/).
 * Each plugin works alone. Contract and code to add on the L2S Login OTP 2FA side:
 * docs/integration-l2s-login-otp-2fa.md.
 *
 *   1. action l2sotp_verification( $user, $method, $result )   L2S Login OTP 2FA -> Login Monitor
 *      Every code sent, accepted or refused is written to the log.
 *   2. filter l2sotp_require_otp( $required, $user )            Login Monitor -> L2S Login OTP 2FA
 *      Before L2S Login OTP 2FA decides whether to ask for a code, Login Monitor scores the login
 *      in progress and returns true when the score reaches the threshold of the settings.
 *
 * SMS alerts are not part of the free plugin (decision of 2026-11-25): the Pro module sends them
 * through the SMS provider of L2S Login OTP 2FA (public function l2sotp_send_sms), next version.
 *
 * Until L2S Login OTP 2FA fires these hooks, the code below simply never runs.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_OTP2FA_Bridge {

	/** @var array User ID => true when the OTP requirement was already logged in this request. */
	private static $required_logged = array();

	public static function init() {
		if ( ! self::active() ) {
			return;
		}
		add_action( 'l2sotp_verification', array( __CLASS__, 'log_verification' ), 10, 3 );
		add_filter( 'l2sotp_require_otp', array( __CLASS__, 'require_otp' ), 10, 2 );
	}

	/** L2S Login OTP 2FA is installed and active. */
	public static function active() {
		return defined( 'L2SOTP_VERSION' ) && class_exists( 'L2SOTP_Menu' );
	}

	/* -------------------------------------------------------- 1. OTP results in the log */

	/**
	 * @param WP_User|int $user   User.
	 * @param string      $method email, sms, totp, recovery, webauthn.
	 * @param string      $result sent, valid, invalid.
	 */
	public static function log_verification( $user, $method, $result ) {
		$user_id = $user instanceof WP_User ? $user->ID : (int) $user;
		$result  = sanitize_key( (string) $result );
		$map     = array(
			'valid'   => L2SLM_Logger::OK,
			'invalid' => L2SLM_Logger::FAIL,
			'sent'    => L2SLM_Logger::INFO,
		);
		// Never the code itself: only the method and the result are logged.
		L2SLM_Logger::log(
			array(
				'event_type'  => L2SLM_Logger::OTP,
				'result'      => isset( $map[ $result ] ) ? $map[ $result ] : L2SLM_Logger::INFO,
				'user_id'     => $user_id,
				'auth_method' => substr( sanitize_key( (string) $method ), 0, 20 ),
				'details'     => substr( $result, 0, 20 ),
			)
		);
	}

	/* -------------------------------------------------- 2. Ask for a code on high risk */

	/**
	 * Called by L2S Login OTP 2FA after the password check, before it decides to ask for a code.
	 * Scores the login with the same signals as a completed login (no automatic block: the
	 * answer only adds a verification step).
	 *
	 * @param bool        $required Whether L2S Login OTP 2FA already requires a code.
	 * @param WP_User|int $user     User who is logging in.
	 * @return bool
	 */
	public static function require_otp( $required, $user ) {
		if ( $required || ! L2SLM_Settings::get( 'otp_on_risk' ) ) {
			return (bool) $required;
		}
		$user = $user instanceof WP_User ? $user : get_userdata( (int) $user );
		if ( ! $user instanceof WP_User ) {
			return false;
		}
		$ip = L2SLM_IP::client();
		if ( L2SLM_IP::is_whitelisted( $ip ) ) {
			return false;
		}

		$risk = L2SLM_Risk::score( L2SLM_Detector::login_signals( $user, $ip ), L2SLM_Risk::is_elevated( $user ) );
		if ( ! self::score_requires_otp( $risk['score'], (int) L2SLM_Settings::get( 'otp_risk_threshold' ) ) ) {
			return false;
		}

		if ( empty( self::$required_logged[ $user->ID ] ) ) {
			self::$required_logged[ $user->ID ] = true;
			L2SLM_Logger::log(
				array(
					'event_type' => L2SLM_Logger::OTP_REQUIRED,
					'result'     => L2SLM_Logger::INFO,
					'user_id'    => $user->ID,
					'risk_score' => $risk['score'],
					'signals'    => $risk['signals'],
					'rule_id'    => 'otp_on_risk',
					'action'     => 'require_otp',
				)
			);
		}
		return true;
	}

	/** Pure rule, easy to test. */
	public static function score_requires_otp( $score, $threshold ) {
		return $threshold > 0 && (int) $score >= (int) $threshold;
	}
}

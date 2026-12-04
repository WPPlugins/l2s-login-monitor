<?php
/**
 * Alerts (section 3.5). E-mail only in the free version. SMS (through L2S Login OTP 2FA),
 * Telegram and webhooks are Pro: the Pro module listens to the l2slm_alert action and lets the
 * administrator choose, for each kind of alert in kinds(), which channels receive it.
 * Noise control: one alert per subject per 15 minutes.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Alerts {

	const THROTTLE = 900;

	/**
	 * Every kind of alert, with its label. Used by the Pro module to build the "which alert goes
	 * to which channel" settings.
	 *
	 * @return array kind => label.
	 */
	public static function kinds() {
		$kinds = array(
			'attack'              => __( 'Attack detected or blocked', 'l2s-login-monitor' ),
			'suspicious_login'    => __( 'Suspicious successful login', 'l2s-login-monitor' ),
			'session_hijack'      => __( 'Session reused from another device', 'l2s-login-monitor' ),
			'not_me'              => __( 'User reported "this was not me"', 'l2s-login-monitor' ),
			'new_admin'           => __( 'Administrator account created or promoted', 'l2s-login-monitor' ),
			'monitor_deactivated' => __( 'L2S Login Monitor deactivated', 'l2s-login-monitor' ),
			'mode_observe'        => __( 'Blocking turned off (observation mode)', 'l2s-login-monitor' ),
		);

		/**
		 * @param array $kinds kind => label.
		 */
		return apply_filters( 'l2slm_alert_kinds', $kinds );
	}

	/**
	 * @param string   $kind    Alert kind (attack, suspicious_login, new_admin, ...).
	 * @param callable $compose Returns array( subject, body ). Called in the site language,
	 *                          so the administrator never gets the attacker's language.
	 * @param string   $key     Throttle key (same key = grouped).
	 */
	public static function send( $kind, callable $compose, $key = '' ) {
		$throttle = 'l2slm_alert_' . md5( $kind . '|' . $key );
		if ( '' !== $key && get_transient( $throttle ) ) {
			return false;
		}
		if ( '' !== $key ) {
			set_transient( $throttle, 1, self::THROTTLE );
		}

		list( $subject, $body ) = L2SLM_I18n::in_site_language(
			static function () use ( $compose ) {
				list( $subject, $body ) = $compose();
				$site                   = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
				$subject                = sprintf( '[%s] L2S Login Monitor: %s', $site, $subject );
				$body                  .= "\n\n" . sprintf(
					/* translators: %s: URL of the L2S Login Monitor log. */
					__( 'Open the log: %s', 'l2s-login-monitor' ),
					admin_url( 'admin.php?page=l2s-login-monitor-log' )
				);
				$body .= "\n" . __( 'You receive this e-mail because alerts are enabled in L2S Login Monitor.', 'l2s-login-monitor' );
				return array( $subject, $body );
			}
		);

		/**
		 * Whether this kind of alert goes to the alert e-mail address. The Pro module turns it off
		 * for the kinds the administrator sends only by SMS or Telegram.
		 *
		 * @param bool   $send_email True by default.
		 * @param string $kind       One of the keys of kinds().
		 */
		$sent = false;
		if ( apply_filters( 'l2slm_alert_email', true, $kind ) ) {
			$sent = wp_mail( L2SLM_Settings::alert_email(), $subject, $body );
		}

		/**
		 * Other channels (Pro: SMS through L2S Login OTP 2FA, Telegram, webhooks), chosen per kind.
		 *
		 * @param string $kind    One of the keys of kinds().
		 * @param string $subject Subject, in the site language.
		 * @param string $body    Plain text body.
		 */
		do_action( 'l2slm_alert', $kind, $subject, $body );

		return $sent;
	}

	/** Lines describing the current request, for alert bodies. Untrusted values are plain text. */
	public static function request_lines( $ip, $login = '' ) {
		$lines = array(
			sprintf( /* translators: %s: IP address. */ __( 'IP address: %s', 'l2s-login-monitor' ), $ip ),
			sprintf( /* translators: %s: device label. */ __( 'Device: %s', 'l2s-login-monitor' ), L2SLM_Logger::device_label( L2SLM_Logger::user_agent() ) ),
			sprintf( /* translators: %s: entry point. */ __( 'Entry point: %s', 'l2s-login-monitor' ), L2SLM_Logger::entry_point() ),
			sprintf( /* translators: %s: date and time. */ __( 'Date: %s', 'l2s-login-monitor' ), wp_date( 'Y-m-d H:i:s T' ) ),
		);
		if ( '' !== $login ) {
			array_unshift( $lines, sprintf( /* translators: %s: account. */ __( 'Account: %s', 'l2s-login-monitor' ), $login ) );
		}
		return implode( "\n", $lines );
	}
}

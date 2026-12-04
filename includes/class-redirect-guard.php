<?php
/**
 * Safe redirects (F-20): after login, logout and lost password, redirect_to may only point
 * to the site itself or to a declared trusted domain.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Redirect_Guard {

	public static function init() {
		add_filter( 'allowed_redirect_hosts', array( __CLASS__, 'allowed_hosts' ) );
		add_filter( 'login_redirect', array( __CLASS__, 'check' ), 99, 3 );
		add_filter( 'logout_redirect', array( __CLASS__, 'check' ), 99, 3 );
		add_filter( 'lostpassword_redirect', array( __CLASS__, 'check' ), 99 );
	}

	/** Adds the trusted domains of the settings to the hosts accepted by wp_safe_redirect(). */
	public static function allowed_hosts( $hosts ) {
		return array_values( array_unique( array_merge( (array) $hosts, (array) L2SLM_Settings::get( 'trusted_redirect_hosts' ) ) ) );
	}

	/**
	 * @param string $redirect_to Target.
	 * @param string $requested   Target requested in the URL (login and logout).
	 */
	public static function check( $redirect_to, $requested = '', $user = null ) {
		if ( '' === (string) $redirect_to ) {
			return $redirect_to;
		}
		$fallback = admin_url();
		if ( 'logout_redirect' === current_filter() || 'lostpassword_redirect' === current_filter() ) {
			$fallback = wp_login_url();
		}
		$safe = wp_validate_redirect( $redirect_to, '' );
		if ( '' === $safe ) {
			L2SLM_Logger::log(
				array(
					'event_type' => L2SLM_Logger::REDIRECT_REFUSED,
					'result'     => L2SLM_Logger::BLOCKED,
					'user_id'    => $user instanceof WP_User ? $user->ID : get_current_user_id(),
					'rule_id'    => 'F-20',
					'details'    => substr( esc_url_raw( $redirect_to ), 0, 200 ),
				)
			);
			return $fallback;
		}
		return $safe;
	}
}

<?php
/**
 * Username scanning (F-03) and XML-RPC (F-04).
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Hardening {

	public static function init() {
		if ( L2SLM_Settings::get( 'block_author_scan' ) ) {
			add_action( 'parse_request', array( __CLASS__, 'author_scan' ), 1 );
		}
		if ( L2SLM_Settings::get( 'hide_rest_users' ) ) {
			add_filter( 'rest_endpoints', array( __CLASS__, 'rest_users' ) );
		}

		$xmlrpc = L2SLM_Settings::get( 'xmlrpc' );
		if ( 'off' === $xmlrpc ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', array( __CLASS__, 'no_auth_methods' ) );
		} elseif ( 'no_multicall' === $xmlrpc ) {
			add_filter( 'xmlrpc_methods', array( __CLASS__, 'no_multicall' ) );
		}
	}

	/**
	 * ?author=N on the front end reveals usernames through the redirect to /author/name/.
	 * Only the query string is read: no database query is added to public pages.
	 */
	public static function author_scan() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read only, public URL.
		if ( is_admin() || ! isset( $_GET['author'] ) ) {
			return;
		}
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::USER_SCAN,
				'result'     => L2SLM_Logger::BLOCKED,
				'rule_id'    => 'F-03',
				'details'    => '?author=',
			)
		);
		wp_safe_redirect( home_url( '/' ), 301 );
		exit;
	}

	/** Lists of users through the REST API only for logged-in users who can list them. */
	public static function rest_users( $endpoints ) {
		if ( current_user_can( 'list_users' ) ) {
			return $endpoints;
		}
		foreach ( array( '/wp/v2/users', '/wp/v2/users/(?P<id>[\d]+)' ) as $route ) {
			unset( $endpoints[ $route ] );
		}
		return $endpoints;
	}

	/** system.multicall allows hundreds of password tries in one request. */
	public static function no_multicall( $methods ) {
		unset( $methods['system.multicall'] );
		return $methods;
	}

	/** XML-RPC off: no method at all (xmlrpc_enabled only disables authenticated methods). */
	public static function no_auth_methods( $methods ) {
		return array();
	}
}

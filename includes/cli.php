<?php
/**
 * WP-CLI commands (section 5, screen 12): wp l2s-login-monitor log | block | unblock | blocks.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_CLI {

	/**
	 * Shows the latest log lines.
	 *
	 * ## OPTIONS
	 *
	 * [--limit=<n>]
	 * : Number of lines. Default 20.
	 *
	 * [--ip=<ip>]
	 * : Only this IP address.
	 *
	 * [--user=<login>]
	 * : Only this account.
	 *
	 * [--format=<format>]
	 * : table, csv or json. Default table.
	 */
	public function log( $args, $assoc ) {
		$filters = array(
			'ip'   => isset( $assoc['ip'] ) ? $assoc['ip'] : '',
			'user' => isset( $assoc['user'] ) ? $assoc['user'] : '',
		);
		$result  = L2SLM_Logger::query( $filters, isset( $assoc['limit'] ) ? (int) $assoc['limit'] : 20, 1 );
		$rows    = array();
		foreach ( $result['rows'] as $r ) {
			$rows[] = array(
				'date_utc' => $r['created_at'],
				'event'    => $r['event_type'],
				'result'   => $r['result'],
				'user_id'  => $r['user_id'],
				'login'    => $r['login_entered'],
				'ip'       => L2SLM_IP::from_storage( $r['ip'] ),
				'entry'    => $r['entry_point'],
				'score'    => $r['risk_score'],
				'decision' => trim( $r['rule_id'] . ' ' . $r['action'] ),
			);
		}
		WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $rows, array_keys( $rows ? $rows[0] : array( 'date_utc' => '' ) ) );
	}

	/**
	 * Blocks an IP address.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : IP address.
	 *
	 * [--minutes=<n>]
	 * : Duration, 0 = permanent. Default 60.
	 */
	public function block( $args, $assoc ) {
		$ip = L2SLM_IP::normalize( $args[0] );
		if ( '' === $ip ) {
			WP_CLI::error( 'Invalid IP address.' );
		}
		$id = L2SLM_Blocker::add( L2SLM_Blocker::TYPE_IP, $ip, 'manual', 'cli', isset( $assoc['minutes'] ) ? (int) $assoc['minutes'] : 60 );
		WP_CLI::success( sprintf( '%s blocked (%s).', $ip, L2SLM_Collector::reference( array( 'id' => $id ) ) ) );
	}

	/**
	 * Removes every block of an IP address.
	 *
	 * ## OPTIONS
	 *
	 * <ip>
	 * : IP address.
	 */
	public function unblock( $args ) {
		$ip = L2SLM_IP::normalize( $args[0] );
		if ( '' === $ip ) {
			WP_CLI::error( 'Invalid IP address.' );
		}
		WP_CLI::success( sprintf( '%d block(s) removed for %s.', L2SLM_Blocker::unblock_ip( $ip ), $ip ) );
	}

	/**
	 * Lists active blocks.
	 *
	 * [--format=<format>]
	 * : table, csv or json. Default table.
	 */
	public function blocks( $args, $assoc ) {
		$rows = L2SLM_Blocker::active();
		WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $rows, array( 'id', 'type', 'value', 'reason', 'source', 'expires_at', 'hits' ) );
	}

	/**
	 * Lists or closes active sessions. Run from the server: the rule "an administrator cannot
	 * close another administrator's sessions" applies to the admin screens, not to WP-CLI.
	 *
	 * ## OPTIONS
	 *
	 * [<action>]
	 * : list (default) or close.
	 *
	 * [<user>]
	 * : Login of the user (required for close).
	 *
	 * [--session=<id>]
	 * : Close only this session (first characters of its id, from the list).
	 *
	 * [--all]
	 * : Close all sessions of the user.
	 *
	 * [--format=<format>]
	 * : table, csv or json. Default table.
	 *
	 * ## EXAMPLES
	 *
	 *     wp l2s-login-monitor sessions
	 *     wp l2s-login-monitor sessions list editeur1
	 *     wp l2s-login-monitor sessions close editeur1 --session=3fa9c2
	 *     wp l2s-login-monitor sessions close editeur1 --all
	 */
	public function sessions( $args, $assoc ) {
		$action = isset( $args[0] ) ? $args[0] : 'list';
		$user   = null;
		if ( isset( $args[1] ) ) {
			$user = get_user_by( 'login', $args[1] );
			if ( ! $user ) {
				WP_CLI::error( 'Unknown user.' );
			}
		}

		if ( 'close' === $action ) {
			if ( ! $user ) {
				WP_CLI::error( 'Give the login of the user.' );
			}
			if ( ! empty( $assoc['all'] ) ) {
				WP_CLI::success( sprintf( '%d session(s) closed.', L2SLM_Sessions::close( $user->ID, null, '', 'WP-CLI' ) ) );
				return;
			}
			if ( empty( $assoc['session'] ) ) {
				WP_CLI::error( 'Use --session=<id> or --all.' );
			}
			$prefix  = strtolower( (string) $assoc['session'] );
			$matches = array_values(
				array_filter(
					L2SLM_Sessions::for_user( $user->ID ),
					static function ( $s ) use ( $prefix ) {
						return 0 === strpos( $s['verifier'], $prefix );
					}
				)
			);
			if ( 1 !== count( $matches ) ) {
				WP_CLI::error( count( $matches ) ? 'Several sessions match: give more characters.' : 'No session matches.' );
			}
			L2SLM_Sessions::close( $user->ID, $matches[0]['verifier'], '', 'WP-CLI' );
			WP_CLI::success( 'Session closed.' );
			return;
		}

		$rows = array();
		foreach ( $user ? L2SLM_Sessions::for_user( $user->ID ) : L2SLM_Sessions::all() as $s ) {
			$u      = get_userdata( $s['user_id'] );
			$rows[] = array(
				'id'            => substr( $s['verifier'], 0, 10 ),
				'user'          => $u ? $u->user_login : $s['user_id'],
				'ip'            => '' !== $s['last_ip'] ? $s['last_ip'] : $s['ip'],
				'device'        => $s['device'],
				'logged_in'     => $s['login'] ? gmdate( 'Y-m-d H:i', $s['login'] ) : '',
				'last_activity' => $s['last'] ? gmdate( 'Y-m-d H:i', $s['last'] ) : '',
				'expires'       => $s['expiration'] ? gmdate( 'Y-m-d H:i', $s['expiration'] ) : '',
			);
		}
		WP_CLI\Utils\format_items( isset( $assoc['format'] ) ? $assoc['format'] : 'table', $rows, array( 'id', 'user', 'ip', 'device', 'logged_in', 'last_activity', 'expires' ) );
	}
}

WP_CLI::add_command( 'l2s-login-monitor', 'L2SLM_CLI' );

<?php
/**
 * Blocks (F-01, F-05): IP, IP + account, CIDR ranges and manual lists.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Blocker {

	const TYPE_IP      = 'ip';
	const TYPE_IP_USER = 'ip_user';
	const TYPE_USER    = 'user'; // Reserved for F-08 (account lock, phase 2).

	const MAX_MINUTES = 1440;

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'l2slm_blocks';
	}

	/** Value stored for an IP + account pair. */
	public static function pair_value( $ip, $login ) {
		return $ip . '|' . strtolower( trim( (string) $login ) );
	}

	/**
	 * Is this request blocked? Whitelist always wins (section 8: never lock out the admin).
	 *
	 * @return array|null The matching block (id, type, value, reason, expires_at) or null.
	 */
	public static function find_block( $ip, $login = '' ) {
		if ( L2SLM_IP::is_whitelisted( $ip ) ) {
			return null;
		}

		if ( L2SLM_IP::in_list( $ip, (array) L2SLM_Settings::get( 'blacklist' ) ) ) {
			return array(
				'id'         => 0,
				'type'       => 'blacklist',
				'value'      => $ip,
				'reason'     => 'blacklist',
				'expires_at' => null,
			);
		}

		global $wpdb;
		$table  = self::table();
		$now    = gmdate( 'Y-m-d H:i:s' );
		$values = array( $ip );
		$types  = array( self::TYPE_IP );
		if ( '' !== (string) $login ) {
			$values[] = self::pair_value( $ip, $login );
			$types[]  = self::TYPE_IP_USER;
		}

		foreach ( $values as $i => $value ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, type, value, reason, expires_at FROM %i WHERE type = %s AND value = %s AND (expires_at IS NULL OR expires_at > %s) ORDER BY id DESC LIMIT 1", $table, $types[ $i ], $value, $now ), ARRAY_A );
			if ( $row ) {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$wpdb->query( $wpdb->prepare( "UPDATE %i SET hits = hits + 1 WHERE id = %d", $table, $row['id'] ) );
				return $row;
			}
		}
		return null;
	}

	/**
	 * Adds a block. Duration doubles with each block of the same value in the last 24 h
	 * (progressive duration, F-01), capped at 24 h. $minutes = 0 means permanent.
	 *
	 * @return int Block id.
	 */
	public static function add( $type, $value, $reason, $source = 'auto', $minutes = null ) {
		global $wpdb;
		$table = self::table();

		if ( null === $minutes ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$previous = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE type = %s AND value = %s AND created_at > %s", $table, $type, $value, gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) ) );
			$minutes  = min( self::MAX_MINUTES, (int) L2SLM_Settings::get( 'block_minutes' ) * ( 2 ** min( 10, $previous ) ) );
		}

		$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$table,
			array(
				'type'       => $type,
				'value'      => substr( (string) $value, 0, 190 ),
				'reason'     => substr( (string) $reason, 0, 60 ),
				'source'     => $source,
				'created_at' => gmdate( 'Y-m-d H:i:s' ),
				'expires_at' => $minutes > 0 ? gmdate( 'Y-m-d H:i:s', time() + $minutes * MINUTE_IN_SECONDS ) : null,
				'hits'       => 0,
			)
		);
		return (int) $wpdb->insert_id;
	}

	public static function remove( $id ) {
		global $wpdb;
		return (bool) $wpdb->delete( self::table(), array( 'id' => (int) $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
	}

	/** Removes every active block of an IP (manual unblock, CLI). */
	public static function unblock_ip( $ip ) {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE (type = %s AND value = %s) OR (type = %s AND value LIKE %s)", $table, self::TYPE_IP, $ip, self::TYPE_IP_USER, $wpdb->esc_like( $ip . '|' ) . '%' ) );
	}

	/** Active blocks for the admin screen. */
	public static function active() {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM %i WHERE expires_at IS NULL OR expires_at > %s ORDER BY id DESC LIMIT 500", $table, gmdate( 'Y-m-d H:i:s' ) ), ARRAY_A );
	}

	public static function purge() {
		global $wpdb;
		$table = self::table();
		// Expired blocks are kept 24 h to compute progressive durations.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE expires_at IS NOT NULL AND expires_at < %s", $table, gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS ) ) );
	}
}

<?php
/**
 * GDPR (section 8): privacy policy text, personal data export and erasure.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Privacy {

	const PAGE = 100;

	public static function init() {
		add_action( 'admin_init', array( __CLASS__, 'policy_text' ) );
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_exporter' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'register_eraser' ) );
		add_action( 'deleted_user', array( __CLASS__, 'delete_user_data' ) );
	}

	public static function policy_text() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		$days    = L2SLM_Settings::retention_days();
		$content = '<p>' . esc_html__( 'To protect this site against unauthorized access, we record login attempts and security events: account, IP address, approximate location, browser and system, date and result. Passwords and verification codes are never recorded.', 'l2s-login-monitor' ) . '</p>'
			. '<p>' . esc_html(
				sprintf(
					/* translators: %d: number of days. */
					__( 'These records are kept for %d days, then deleted automatically. They stay on this site and are not sent to third parties.', 'l2s-login-monitor' ),
					$days
				)
			) . '</p>';
		wp_add_privacy_policy_content( 'L2S Login Monitor', wp_kses_post( $content ) );
	}

	public static function register_exporter( $exporters ) {
		$exporters['l2s-login-monitor'] = array(
			'exporter_friendly_name' => __( 'L2S Login Monitor login log', 'l2s-login-monitor' ),
			'callback'               => array( __CLASS__, 'export' ),
		);
		return $exporters;
	}

	public static function register_eraser( $erasers ) {
		$erasers['l2s-login-monitor'] = array(
			'eraser_friendly_name' => __( 'L2S Login Monitor login log', 'l2s-login-monitor' ),
			'callback'             => array( __CLASS__, 'erase' ),
		);
		return $erasers;
	}

	public static function export( $email, $page = 1 ) {
		global $wpdb;
		$user = get_user_by( 'email', $email );
		if ( ! $user ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}
		$table  = L2SLM_Logger::table();
		$offset = ( max( 1, (int) $page ) - 1 ) * self::PAGE;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, created_at, event_type, result, ip, country, city, device_label, entry_point FROM %i WHERE user_id = %d ORDER BY id LIMIT %d OFFSET %d", $table, $user->ID, self::PAGE, $offset ), ARRAY_A );

		$data = array();
		foreach ( $rows as $row ) {
			$data[] = array(
				'group_id'    => 'l2s-login-monitor',
				'group_label' => __( 'Login log', 'l2s-login-monitor' ),
				'item_id'     => 'l2s-login-monitor-' . $row['id'],
				'data'        => array(
					array(
						'name'  => __( 'Date (UTC)', 'l2s-login-monitor' ),
						'value' => $row['created_at'],
					),
					array(
						'name'  => __( 'Event', 'l2s-login-monitor' ),
						'value' => $row['event_type'],
					),
					array(
						'name'  => __( 'Result', 'l2s-login-monitor' ),
						'value' => $row['result'],
					),
					array(
						'name'  => __( 'IP address', 'l2s-login-monitor' ),
						'value' => L2SLM_IP::from_storage( $row['ip'] ),
					),
					array(
						'name'  => __( 'Location', 'l2s-login-monitor' ),
						'value' => trim( $row['country'] . ' ' . $row['city'] ),
					),
					array(
						'name'  => __( 'Device', 'l2s-login-monitor' ),
						'value' => $row['device_label'],
					),
					array(
						'name'  => __( 'Entry point', 'l2s-login-monitor' ),
						'value' => $row['entry_point'],
					),
				),
			);
		}
		return array(
			'data' => $data,
			'done' => count( $rows ) < self::PAGE,
		);
	}

	public static function erase( $email, $page = 1 ) {
		$user    = get_user_by( 'email', $email );
		$removed = $user ? self::delete_user_data( $user->ID ) : 0;
		return array(
			'items_removed'  => $removed > 0,
			'items_retained' => false,
			'messages'       => array(),
			'done'           => true,
		);
	}

	/** Removes log lines and known devices of a user. */
	public static function delete_user_data( $user_id ) {
		global $wpdb;
		$n  = (int) $wpdb->delete( L2SLM_Logger::table(), array( 'user_id' => (int) $user_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$n += (int) $wpdb->delete( L2SLM_Detector::devices_table(), array( 'user_id' => (int) $user_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		return $n;
	}
}

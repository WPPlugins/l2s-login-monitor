<?php
/**
 * Deletes every L2S Login Monitor data, unless "keep the data" is checked (section 7).
 *
 * @package L2SLM
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

$l2slm_settings = get_option( 'l2slm_settings' );
if ( is_array( $l2slm_settings ) && ! empty( $l2slm_settings['keep_data'] ) ) {
	return;
}

global $wpdb;
foreach ( array( 'events', 'attempts', 'blocks', 'devices', 'incidents' ) as $l2slm_table ) {
	$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . 'l2slm_' . $l2slm_table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.DirectDatabaseQuery.SchemaChange
}

delete_option( 'l2slm_settings' );
delete_metadata( 'user', 0, 'l2slm_revoked', '', true );
delete_option( 'l2slm_db_version' );
delete_option( 'l2slm_db_error' );
wp_clear_scheduled_hook( 'l2slm_daily' );

foreach ( wp_roles()->role_objects as $l2slm_role ) {
	$l2slm_role->remove_cap( 'l2slm_view' );
}

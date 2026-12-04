<?php
/**
 * Start-up, activation, database schema and migrations, scheduled tasks.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Plugin {

	const CRON      = 'l2slm_daily';
	const CAP_VIEW  = 'l2slm_view';
	const DB_OPTION = 'l2slm_db_version';
	const DB_ERROR  = 'l2slm_db_error';

	/** The five tables, without the prefix. */
	const TABLES = array( 'events', 'attempts', 'blocks', 'devices', 'incidents' );

	public static function boot() {
		L2SLM_I18n::init();

		self::maybe_upgrade();

		L2SLM_Collector::init();
		L2SLM_Sessions::init();
		L2SLM_Session_Guard::init();
		L2SLM_User_Notices::init();
		L2SLM_Redirect_Guard::init();
		L2SLM_Hardening::init();
		L2SLM_Privacy::init();
		L2SLM_OTP2FA_Bridge::init();

		add_action( self::CRON, array( __CLASS__, 'daily' ) );
		add_action( 'update_option_' . L2SLM_Settings::OPTION, array( __CLASS__, 'settings_changed' ), 10, 2 );
		add_action( 'deactivate_plugin', array( __CLASS__, 'before_deactivation' ) );

		if ( is_admin() ) {
			require_once L2SLM_PATH . 'admin/class-admin.php';
			L2SLM_Admin::init();
		}
	}

	public static function activate() {
		self::install_schema();

		$settings = get_option( L2SLM_Settings::OPTION );
		if ( ! is_array( $settings ) ) {
			// Section 8: the IP of the administrator who activates the plugin is whitelisted.
			$defaults              = L2SLM_Settings::defaults();
			$ip                    = L2SLM_IP::client();
			$defaults['whitelist'] = '0.0.0.0' === $ip ? array() : array( $ip );
			add_option( L2SLM_Settings::OPTION, $defaults, '', false );
		}
		L2SLM_Settings::flush_cache();

		$admin = get_role( 'administrator' );
		if ( $admin ) {
			$admin->add_cap( self::CAP_VIEW );
		}

		if ( ! wp_next_scheduled( self::CRON ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', self::CRON );
		}
		set_transient( 'l2slm_activated', 1, MINUTE_IN_SECONDS * 5 );
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( self::CRON );
	}

	/**
	 * F-33: the alert must leave while Login Monitor is still running. A deactivation by renaming
	 * the folder or by L2SLM_DISABLE can only be seen afterwards.
	 */
	public static function before_deactivation( $plugin ) {
		if ( plugin_basename( L2SLM_FILE ) !== $plugin ) {
			return;
		}
		$by = wp_get_current_user();
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::MONITOR_DISABLED,
				'result'     => L2SLM_Logger::INFO,
				'user_id'    => $by->ID,
			)
		);
		L2SLM_Logger::flush();
		L2SLM_Alerts::send(
			'monitor_deactivated',
			static function () use ( $by ) {
				return array(
					__( 'L2S Login Monitor has been deactivated', 'l2s-login-monitor' ),
					sprintf(
						/* translators: %s: account. */
						__( 'Deactivated by: %s', 'l2s-login-monitor' ),
						$by->exists() ? $by->user_login : '-'
					) . "\n" . L2SLM_Alerts::request_lines( L2SLM_IP::client() ) . "\n\n" . __( 'Login protection is off until the plugin is activated again.', 'l2s-login-monitor' ),
				);
			}
		);
	}

	/** F-33: every settings change is logged; switching to observation mode is alerted. */
	public static function settings_changed( $old_value, $new_value ) {
		$old_value     = is_array( $old_value ) ? $old_value : array();
		$new_value     = is_array( $new_value ) ? $new_value : array();
		$changed = array();
		foreach ( $new_value as $key => $value ) {
			if ( ! array_key_exists( $key, $old_value ) || $old_value[ $key ] !== $value ) {
				$changed[] = $key;
			}
		}
		if ( ! $changed ) {
			return;
		}
		L2SLM_Logger::log(
			array(
				'event_type' => L2SLM_Logger::SETTINGS_CHANGED,
				'result'     => L2SLM_Logger::INFO,
				'user_id'    => get_current_user_id(),
				'details'    => implode( ',', $changed ),
			)
		);
		if ( isset( $old_value['mode'], $new_value['mode'] ) && 'block' === $old_value['mode'] && 'observe' === $new_value['mode'] ) {
			$by = wp_get_current_user();
			L2SLM_Alerts::send(
				'mode_observe',
				static function () use ( $by ) {
					return array(
						__( 'Blocking turned off (observation mode)', 'l2s-login-monitor' ),
						sprintf( /* translators: %s: account. */ __( 'Changed by: %s', 'l2s-login-monitor' ), $by->exists() ? $by->user_login : '-' ),
					);
				}
			);
		}
	}

	public static function daily() {
		L2SLM_Logger::purge();
		L2SLM_Detector::purge();
		L2SLM_Blocker::purge();
	}

	/**
	 * Runs the schema update after a plugin update. Only in the admin: public pages never pay for it
	 * (the version option is autoloaded, so the check itself costs no query).
	 */
	private static function maybe_upgrade() {
		if ( ! is_admin() || (int) get_option( self::DB_OPTION ) >= L2SLM_DB_VERSION ) {
			return;
		}
		self::install_schema();
	}

	/**
	 * Creates or updates the tables, then checks that all of them exist. The schema version is saved
	 * only when they do; otherwise the database error is kept for an admin notice and the next admin
	 * page load tries again. Nothing is printed, so activation never produces unexpected output.
	 *
	 * @return bool True when every table exists.
	 */
	public static function install_schema() {
		global $wpdb;

		$from       = (int) get_option( self::DB_OPTION );
		$suppressed = $wpdb->suppress_errors( true );

		if ( $from > 0 && $from < 2 ) {
			self::drop_old_blocks_index();
		}
		$error   = self::create_tables();
		$missing = self::missing_tables();

		$wpdb->suppress_errors( $suppressed );

		if ( $missing ) {
			update_option(
				self::DB_ERROR,
				array(
					'tables' => $missing,
					'error'  => substr( $error, 0, 300 ),
				),
				false
			);
			return false;
		}
		delete_option( self::DB_ERROR );
		update_option( self::DB_OPTION, L2SLM_DB_VERSION, true );
		return true;
	}

	/** Tables of the plugin that do not exist, without the prefix. */
	public static function missing_tables() {
		global $wpdb;
		$missing = array();
		foreach ( self::TABLES as $name ) {
			$table = $wpdb->prefix . 'l2slm_' . $name;
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema check at install time.
			$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
			if ( $found !== $table ) {
				$missing[] = $name;
			}
		}
		return $missing;
	}

	/**
	 * Schema 1 had an index on (type, value) longer than 767 bytes in utf8mb4. Schema 2 indexes a
	 * prefix of value under another name; the old index is removed where it exists.
	 */
	private static function drop_old_blocks_index() {
		global $wpdb;
		$table = $wpdb->prefix . 'l2slm_blocks';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema migration.
		$index = $wpdb->get_var( $wpdb->prepare( 'SHOW INDEX FROM %i WHERE Key_name = %s', $table, 'type_value' ) );
		if ( null !== $index ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- schema migration.
			$wpdb->query( $wpdb->prepare( 'ALTER TABLE %i DROP INDEX type_value', $table ) );
		}
	}

	/**
	 * Five tables (section 7). dbDelta also handles later schema changes.
	 * Indexes stay under 767 bytes in utf8mb4 (4 bytes per character), the limit of older MySQL.
	 *
	 * @return string Database errors, if any ('' when none).
	 */
	public static function create_tables() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$c = $wpdb->get_charset_collate();
		$p = $wpdb->prefix . 'l2slm_';

		$sql = array();

		$sql[] = "CREATE TABLE {$p}events (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at datetime NOT NULL,
  event_type varchar(40) NOT NULL,
  result varchar(12) NOT NULL,
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  login_entered varchar(80) NOT NULL DEFAULT '',
  ip varbinary(16) NOT NULL DEFAULT '',
  country char(2) NOT NULL DEFAULT '',
  city varchar(80) NOT NULL DEFAULT '',
  device_label varchar(60) NOT NULL DEFAULT '',
  user_agent varchar(255) NOT NULL DEFAULT '',
  entry_point varchar(20) NOT NULL DEFAULT '',
  auth_method varchar(20) NOT NULL DEFAULT '',
  risk_score tinyint(3) unsigned DEFAULT NULL,
  signals text,
  rule_id varchar(40) NOT NULL DEFAULT '',
  action varchar(40) NOT NULL DEFAULT '',
  session_hash char(64) NOT NULL DEFAULT '',
  details varchar(255) NOT NULL DEFAULT '',
  PRIMARY KEY  (id),
  KEY created_at (created_at),
  KEY user_id (user_id),
  KEY ip (ip),
  KEY event_type (event_type)
) {$c};";

		$sql[] = "CREATE TABLE {$p}attempts (
  attempt_key char(64) NOT NULL,
  count int(10) unsigned NOT NULL DEFAULT 0,
  window_start int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (attempt_key),
  KEY window_start (window_start)
) {$c};";

		$sql[] = "CREATE TABLE {$p}blocks (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  type varchar(12) NOT NULL,
  value varchar(190) NOT NULL,
  reason varchar(60) NOT NULL DEFAULT '',
  source varchar(12) NOT NULL DEFAULT 'auto',
  created_at datetime NOT NULL,
  expires_at datetime DEFAULT NULL,
  hits int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY type_value_prefix (type,value(150)),
  KEY expires_at (expires_at)
) {$c};";

		$sql[] = "CREATE TABLE {$p}devices (
  user_id bigint(20) unsigned NOT NULL,
  device_hash char(64) NOT NULL,
  label varchar(60) NOT NULL DEFAULT '',
  country char(2) NOT NULL DEFAULT '',
  first_seen datetime NOT NULL,
  last_seen datetime NOT NULL,
  trusted tinyint(1) NOT NULL DEFAULT 0,
  PRIMARY KEY  (user_id,device_hash)
) {$c};";

		$sql[] = "CREATE TABLE {$p}incidents (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created_at datetime NOT NULL,
  severity varchar(10) NOT NULL DEFAULT 'medium',
  status varchar(12) NOT NULL DEFAULT 'new',
  title varchar(190) NOT NULL DEFAULT '',
  event_ids text,
  assignee bigint(20) unsigned NOT NULL DEFAULT 0,
  notes text,
  resolved_at datetime DEFAULT NULL,
  PRIMARY KEY  (id),
  KEY status (status),
  KEY created_at (created_at)
) {$c};";

		$errors = array();
		foreach ( $sql as $statement ) {
			$wpdb->last_error = '';
			dbDelta( $statement );
			if ( '' !== $wpdb->last_error ) {
				$errors[] = $wpdb->last_error;
			}
		}
		return implode( ' | ', $errors );
	}
}

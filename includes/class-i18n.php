<?php
/**
 * Languages of L2S Login Monitor: English (source), French, Spanish, German, like L2S Login OTP 2FA.
 *
 * Texts are written in English with the standard WordPress functions (__(), esc_html__() …,
 * domain "l2s-login-monitor"). On sites installed from WordPress.org, translations come as language
 * packs from translate.wordpress.org; the .po/.mo files in /languages are the source of those
 * translations and are used during development (they are left out of the WordPress.org package).
 *
 * Language rule:
 *   - the language WordPress chose for the request: the login page selector (wp_lang), then the
 *     user's profile language, then the site language (determine_locale());
 *   - any regional variant uses the base translation: fr_BE, fr_CA → fr_FR, es_MX → es_ES, de_CH → de_DE;
 *   - any other language → English.
 * E-mail alerts always use the site language, never the language of the visitor who triggered them.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_I18n {

	const DOMAIN    = 'l2s-login-monitor';
	const SUPPORTED = array(
		'fr' => 'fr_FR',
		'es' => 'es_ES',
		'de' => 'de_DE',
	);

	public static function init() {
		// WordPress 6.7+ expects translations to be loaded at init or later.
		add_action( 'init', array( __CLASS__, 'load' ), 1 );
		add_action( 'change_locale', array( __CLASS__, 'reload' ) );
	}

	public static function load() {
		self::load_for( function_exists( 'determine_locale' ) ? determine_locale() : get_locale() );
	}

	/** After switch_to_locale() / restore_previous_locale(). */
	public static function reload( $locale ) {
		unload_textdomain( self::DOMAIN, true );
		self::load_for( $locale );
	}

	/** File locale for a WordPress locale, or '' for English. */
	public static function file_locale( $locale ) {
		$code = strtolower( substr( (string) $locale, 0, 2 ) );
		return isset( self::SUPPORTED[ $code ] ) ? self::SUPPORTED[ $code ] : '';
	}

	private static function load_for( $locale ) {
		$file_locale = self::file_locale( $locale );
		if ( '' === $file_locale ) {
			return;
		}
		// A language pack from WordPress.org (wp-content/languages/plugins) wins when present.
		$pack = WP_LANG_DIR . '/plugins/' . self::DOMAIN . '-' . $locale . '.mo';
		if ( is_readable( $pack ) ) {
			load_textdomain( self::DOMAIN, $pack, $locale );
		}
		$bundled = L2SLM_PATH . 'languages/' . self::DOMAIN . '-' . $file_locale . '.mo';
		if ( is_readable( $bundled ) ) {
			load_textdomain( self::DOMAIN, $bundled, $locale );
		}
	}

	/**
	 * Runs $callback in the site language (alerts sent to the administrator).
	 *
	 * @param callable $callback Builds and returns a value.
	 * @return mixed
	 */
	public static function in_site_language( callable $callback ) {
		$switched = switch_to_locale( get_locale() );
		try {
			return $callback();
		} finally {
			if ( $switched ) {
				restore_previous_locale();
			}
		}
	}
}

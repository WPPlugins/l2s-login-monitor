<?php
/**
 * "Documentation" page of the L2S Login Monitor menu (FR / EN / ES / DE, like L2S Login OTP 2FA).
 *
 * The texts live in includes/docs/<lang>.html; the language follows the user's language,
 * any other language falls back to English.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Admin_Docs {

	const PAGE = 'l2s-login-monitor-docs';

	/** Language code of the documentation to show: fr, es, de or en. */
	public static function lang() {
		$file_locale = L2SLM_I18n::file_locale( determine_locale() );
		return '' === $file_locale ? 'en' : substr( $file_locale, 0, 2 );
	}

	public static function page() {
		if ( ! current_user_can( L2SLM_Plugin::CAP_VIEW ) ) {
			wp_die( esc_html__( 'You are not allowed to do this.', 'l2s-login-monitor' ), 403 );
		}
		$dir  = L2SLM_PATH . 'includes/docs/';
		$file = $dir . self::lang() . '.html';
		if ( ! is_readable( $file ) ) {
			$file = $dir . 'en.html';
		}
		$html = (string) file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file shipped with the plugin.
		?>
		<div class="wrap l2s-login-monitor">
			<div class="l2slm-doc-head">
				<img src="<?php echo esc_url( L2SLM_URL . 'assets/images/logo.svg' ); ?>" width="56" height="56" alt="L2S Login Monitor">
				<div>
					<div class="l2slm-doc-title">L2S Login Monitor</div>
					<div class="l2slm-doc-meta">v<?php echo esc_html( L2SLM_VERSION ); ?> · <a href="https://www.l2s.io" target="_blank" rel="noopener">L2S.io</a></div>
				</div>
			</div>
			<?php echo wp_kses_post( $html ); ?>
		</div>
		<?php
	}
}

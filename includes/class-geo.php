<?php
/**
 * Geolocation (section 7) belongs to the Pro module (decision of 2026-11-25). The free plugin
 * ships no database and returns empty values; the Pro module fills them through the
 * l2slm_geo_lookup filter. No external call from the free plugin, ever.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_Geo {

	/**
	 * @param string $ip IP address.
	 * @return array{country:string,city:string}
	 */
	public static function lookup( $ip ) {
		$result = array(
			'country' => '',
			'city'    => '',
		);

		/**
		 * Lets the Pro module (local database) provide country (ISO 3166-1 alpha-2) and city.
		 *
		 * @param array  $result Empty country and city.
		 * @param string $ip     Client IP.
		 */
		$result = apply_filters( 'l2slm_geo_lookup', $result, $ip );

		return array(
			'country' => strtoupper( substr( preg_replace( '/[^A-Za-z]/', '', (string) ( $result['country'] ?? '' ) ), 0, 2 ) ),
			'city'    => substr( sanitize_text_field( (string) ( $result['city'] ?? '' ) ), 0, 80 ),
		);
	}
}

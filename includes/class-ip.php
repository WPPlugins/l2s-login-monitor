<?php
/**
 * Client IP address: detection behind trusted proxies, CIDR matching, storage format.
 *
 * @package L2SLM
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class L2SLM_IP {

	/** @var string|null */
	private static $client = null;

	/**
	 * Real client IP. Forwarding headers are read only when REMOTE_ADDR is a declared
	 * trusted proxy, otherwise anyone could fake an address (section 8).
	 */
	public static function client() {
		if ( null !== self::$client ) {
			return self::$client;
		}

		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? self::normalize( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
		$ip     = $remote;

		$proxies = (array) L2SLM_Settings::get( 'trusted_proxies' );
		if ( '' !== $remote && $proxies && self::in_list( $remote, $proxies ) ) {
			$header = (string) L2SLM_Settings::get( 'proxy_header' );
			if ( ! empty( $_SERVER[ $header ] ) ) {
				$chain = array_map( 'trim', explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) ) ) );
				// Walk from the right: the first address that is not a trusted proxy is the client.
				for ( $i = count( $chain ) - 1; $i >= 0; $i-- ) {
					$candidate = self::normalize( $chain[ $i ] );
					if ( '' === $candidate ) {
						break;
					}
					$ip = $candidate;
					if ( ! self::in_list( $candidate, $proxies ) ) {
						break;
					}
				}
			}
		}

		self::$client = '' !== $ip ? $ip : '0.0.0.0';
		return self::$client;
	}

	/** Returns a valid IP in canonical form, or ''. */
	public static function normalize( $ip ) {
		$ip = trim( (string) $ip );
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return '';
		}
		// IPv4-mapped IPv6 (::ffff:1.2.3.4) is treated as IPv4.
		if ( 16 === strlen( $packed ) && 0 === strncmp( $packed, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) ) {
			return (string) inet_ntop( substr( $packed, 12 ) );
		}
		return (string) inet_ntop( $packed );
	}

	/** True if $ip is an address of the list or falls in one of its CIDR ranges. */
	public static function in_list( $ip, array $entries ) {
		foreach ( $entries as $entry ) {
			if ( self::matches( $ip, $entry ) ) {
				return true;
			}
		}
		return false;
	}

	public static function matches( $ip, $entry ) {
		$entry = trim( (string) $entry );
		if ( '' === $entry ) {
			return false;
		}
		if ( false === strpos( $entry, '/' ) ) {
			return self::normalize( $entry ) === $ip;
		}
		list( $subnet, $bits ) = explode( '/', $entry, 2 );
		$ip_bin                = inet_pton( $ip );
		$sub_bin               = inet_pton( self::normalize( $subnet ) ? self::normalize( $subnet ) : '0' );
		if ( false === $ip_bin || false === $sub_bin || strlen( $ip_bin ) !== strlen( $sub_bin ) ) {
			return false;
		}
		$bits = (int) $bits;
		$max  = strlen( $ip_bin ) * 8;
		if ( $bits < 0 || $bits > $max ) {
			return false;
		}
		$bytes = intdiv( $bits, 8 );
		if ( $bytes && 0 !== strncmp( $ip_bin, $sub_bin, $bytes ) ) {
			return false;
		}
		$rest = $bits % 8;
		if ( 0 === $rest ) {
			return true;
		}
		$mask = chr( ( 0xff << ( 8 - $rest ) ) & 0xff );
		return ( $ip_bin[ $bytes ] & $mask ) === ( $sub_bin[ $bytes ] & $mask );
	}

	/** Keeps only valid IPs and CIDR ranges from a textarea or an array. */
	public static function clean_list( $raw ) {
		$items = is_array( $raw ) ? $raw : preg_split( '/[\r\n,]+/', (string) $raw );
		$clean = array();
		foreach ( $items as $item ) {
			$item = trim( (string) $item );
			if ( '' === $item ) {
				continue;
			}
			if ( false !== strpos( $item, '/' ) ) {
				list( $subnet, $bits ) = explode( '/', $item, 2 );
				$subnet                = self::normalize( $subnet );
				$max                   = ( false !== strpos( $subnet, ':' ) ) ? 128 : 32;
				if ( '' !== $subnet && ctype_digit( $bits ) && (int) $bits <= $max ) {
					$clean[] = $subnet . '/' . (int) $bits;
				}
			} else {
				$ip = self::normalize( $item );
				if ( '' !== $ip ) {
					$clean[] = $ip;
				}
			}
		}
		return array_values( array_unique( $clean ) );
	}

	/**
	 * Value written to the log: full address, or anonymized like WordPress core
	 * (last octet in IPv4, /48 kept in IPv6) when the option is on.
	 *
	 * @return string Binary (4 or 16 bytes).
	 */
	public static function for_storage( $ip ) {
		if ( L2SLM_Settings::get( 'anonymize_ip' ) ) {
			$ip = wp_privacy_anonymize_ip( $ip );
		}
		$packed = inet_pton( $ip );
		return false === $packed ? '' : $packed;
	}

	/** Binary column value back to text. */
	public static function from_storage( $bin ) {
		if ( ! is_string( $bin ) || ( 4 !== strlen( $bin ) && 16 !== strlen( $bin ) ) ) {
			return '';
		}
		return (string) inet_ntop( $bin );
	}

	public static function is_whitelisted( $ip = null ) {
		$ip = null === $ip ? self::client() : $ip;
		return self::in_list( $ip, (array) L2SLM_Settings::get( 'whitelist' ) );
	}
}

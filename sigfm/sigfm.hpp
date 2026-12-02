#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/*
 * sigfm_match - compare two raw grayscale fingerprint images
 *
 * @sample:  enrolled image buffer (width * height bytes, 8-bit grayscale)
 * @live:    live capture buffer   (width * height bytes, 8-bit grayscale)
 * @width:   image width in pixels
 * @height:  image height in pixels
 *
 * Returns a match score >= 0.
 * Score >= 5 is considered a match (correct finger typically scores 10-500+,
 * wrong finger typically scores 0-4).
 */
int sigfm_match(const unsigned char *sample,
                const unsigned char *live,
                int width,
                int height);

#ifdef __cplusplus
}
#endif

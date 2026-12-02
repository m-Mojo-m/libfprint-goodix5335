/*
 * sigfm.cpp - Fingerprint matching wrapper for goodix5335 libfprint driver
 *
 * Provides a simple C-callable sigfm_match() function using standard OpenCV
 * (no opencv_contrib / xfeatures2d required).
 *
 * Algorithm:
 *   1. Wrap raw pixel buffers as cv::Mat (no copy)
 *   2. Apply CLAHE contrast enhancement
 *   3. Detect ORB keypoints and compute descriptors
 *   4. Match descriptors with BFMatcher + Hamming distance
 *   5. Apply Lowe's ratio test to filter good matches
 *   6. Return count of good matches as the score
 *
 * Threshold: score >= 5 → match (same finger typically scores 15-300+)
 *
 * License: MIT (same as upstream SIGFM)
 */

#include "sigfm.hpp"

#include <opencv2/core.hpp>
#include <opencv2/imgproc.hpp>
#include <opencv2/features2d.hpp>

extern "C" int
sigfm_match(const unsigned char *sample,
            const unsigned char *live,
            int width,
            int height)
{
    if (!sample || !live || width <= 0 || height <= 0)
        return 0;

    /* Wrap raw buffers as OpenCV matrices (no data copy) */
    cv::Mat img_sample(height, width, CV_8UC1,
                       const_cast<unsigned char *>(sample));
    cv::Mat img_live(height, width, CV_8UC1,
                     const_cast<unsigned char *>(live));

    /* CLAHE contrast enhancement - improves keypoint detection on
     * low-contrast capacitive sensor images */
    cv::Ptr<cv::CLAHE> clahe = cv::createCLAHE(2.0, cv::Size(4, 4));
    cv::Mat enh_sample, enh_live;
    clahe->apply(img_sample, enh_sample);
    clahe->apply(img_live,   enh_live);

    /* ORB detector - fast, works well on small fingerprint images,
     * no opencv_contrib dependency */
    cv::Ptr<cv::ORB> orb = cv::ORB::create(
        500,   /* nfeatures    */
        1.2f,  /* scaleFactor  */
        8,     /* nlevels      */
        31,    /* edgeThreshold */
        0,     /* firstLevel   */
        2,     /* WTA_K        */
        cv::ORB::HARRIS_SCORE,
        31,    /* patchSize    */
        20     /* fastThreshold */
    );

    std::vector<cv::KeyPoint> kp_sample, kp_live;
    cv::Mat desc_sample, desc_live;

    orb->detectAndCompute(enh_sample, cv::noArray(), kp_sample, desc_sample);
    orb->detectAndCompute(enh_live,   cv::noArray(), kp_live,   desc_live);

    if (desc_sample.empty() || desc_live.empty())
        return 0;

    /* BFMatcher with Hamming distance (correct for ORB binary descriptors) */
    cv::BFMatcher matcher(cv::NORM_HAMMING);
    std::vector<std::vector<cv::DMatch>> knn_matches;
    matcher.knnMatch(desc_sample, desc_live, knn_matches, 2);

    /* Lowe's ratio test - keep only unambiguous matches */
    const float ratio_thresh = 0.75f;
    int good_matches = 0;
    for (const auto &m : knn_matches) {
        if (m.size() == 2 && m[0].distance < ratio_thresh * m[1].distance)
            ++good_matches;
    }

    return good_matches;
}

#pragma once
// Update checker: asks GitHub for the latest release of this project, at most
// once a day in the background (Settings > Network turns that off) or on
// Help > Check for Updates. An AppImage replaces itself with the new one after
// checking its SHA-256; a .deb, .rpm or source build gets the download page.
// The only request is to api.github.com (and, when updating, the release
// asset), with no data about the user beyond the version in the User-Agent.

#include <QDialog>
#include <QObject>
#include <QPointer>
#include <QString>

class QNetworkAccessManager;
class QNetworkReply;
class QLabel;
class QProgressBar;
class QPushButton;
class QTextBrowser;

namespace ce::gui {

struct ReleaseInfo {
    QString version;        // "1.3.0" (the tag without its "v")
    QString pageUrl;        // the release page
    QString notes;          // release notes, Markdown
    QString appImageUrl;    // the x86-64 AppImage asset, if the release has one
    QString checksumUrl;    // its ".sha256" asset
    qint64 appImageSize = 0;
};

/// Parse GitHub's /releases/latest answer; nullopt-like empty version on garbage.
ReleaseInfo parseRelease(const QByteArray& json);
/// a > b for dotted version numbers ("1.10.0" > "1.9.2"); a leading "v" is ignored.
bool versionNewer(const QString& a, const QString& b);
QString currentVersion();
/// The running AppImage file when it can be replaced in place, else empty.
QString replaceableAppImage();
/// Whether automatic checks run: the setting, unless CE_NO_UPDATE_CHECK is
/// set, the build turned them off, or Qt runs without a display (tests).
bool automaticUpdateChecksAllowed();
bool automaticUpdateChecksEnabled();
void setAutomaticUpdateChecksEnabled(bool on);

class UpdateChecker : public QObject {
    Q_OBJECT
public:
    explicit UpdateChecker(QObject* parent = nullptr);
    /// A background check, if enabled and the last one was a day or more ago.
    void checkIfDue();
    /// A check the user asked for; it reports every outcome.
    void checkNow();
signals:
    void updateAvailable(const ce::gui::ReleaseInfo& release, bool userAsked);
    void upToDate(const QString& latest);
    void checkFailed(const QString& reason);
private:
    void start(bool userAsked);
    QNetworkAccessManager* network_;
    QPointer<QNetworkReply> reply_;
};

/// What's new, and Update now / Download page / Skip this version / Later.
class UpdateDialog : public QDialog {
    Q_OBJECT
public:
    UpdateDialog(const ReleaseInfo& release, QWidget* parent = nullptr);
signals:
    /// The AppImage was replaced; restarting runs the new version.
    void restartRequested();
private:
    void startDownload();
    void finishDownload();
    void fail(const QString& reason);
    ReleaseInfo release_;
    QNetworkAccessManager* network_;
    QPointer<QNetworkReply> reply_;
    QString target_;          // the AppImage being replaced
    QString partial_;         // the download beside it
    QByteArray expectedSha_;
    QLabel* status_;
    QProgressBar* progress_;
    QPushButton* updateButton_;
    QPushButton* skipButton_;
    QPushButton* laterButton_;
};

} // namespace ce::gui

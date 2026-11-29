#include "gui/updater.hpp"
#include "gui/icons.hpp"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProgressBar>
#include <QPushButton>
#include <QSettings>
#include <QSysInfo>
#include <QTextBrowser>
#include <QUrl>
#include <QVBoxLayout>

#include <cstdio>
#include <unistd.h>

#ifndef CECORE_VERSION
#define CECORE_VERSION "0.0.0"
#endif

namespace ce::gui {

namespace {
constexpr const char* kLatestReleaseUrl = "https://api.github.com/repos/wleeaf/cheat-engine-linux/releases/latest";
constexpr const char* kReleasesPage = "https://github.com/wleeaf/cheat-engine-linux/releases/latest";
constexpr const char* kAutoKey = "updates/checkAutomatically";
constexpr const char* kLastCheckKey = "updates/lastCheck";
constexpr const char* kSkippedKey = "updates/skippedVersion";

QNetworkRequest request(const QUrl& url) {
    QNetworkRequest r(url);
    r.setHeader(QNetworkRequest::UserAgentHeader, QStringLiteral("cheat-engine-linux/%1").arg(currentVersion()));
    r.setRawHeader("Accept", url.host() == "api.github.com" ? "application/vnd.github+json" : "*/*");
    r.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    r.setTransferTimeout(30000);
    return r;
}

QList<int> versionParts(QString v) {
    v = v.trimmed();
    if (v.startsWith('v') || v.startsWith('V')) v = v.mid(1);
    // "1.3.0-rc1": the pre-release suffix does not count as newer.
    v = v.section('-', 0, 0).section('+', 0, 0);
    QList<int> parts;
    for (const auto& piece : v.split('.')) parts << piece.toInt();
    while (parts.size() < 3) parts << 0;
    return parts;
}
} // namespace

QString currentVersion() { return QStringLiteral(CECORE_VERSION); }

bool versionNewer(const QString& a, const QString& b) {
    const auto x = versionParts(a), y = versionParts(b);
    for (int i = 0; i < std::max(x.size(), y.size()); ++i) {
        const int l = i < x.size() ? x[i] : 0, r = i < y.size() ? y[i] : 0;
        if (l != r) return l > r;
    }
    return false;
}

ReleaseInfo parseRelease(const QByteArray& json) {
    ReleaseInfo info;
    const auto root = QJsonDocument::fromJson(json).object();
    if (root.value("draft").toBool() || root.value("prerelease").toBool()) return info;
    QString tag = root.value("tag_name").toString().trimmed();
    if (tag.startsWith('v') || tag.startsWith('V')) tag = tag.mid(1);
    if (tag.isEmpty() || !tag.front().isDigit()) return info;
    info.version = tag;
    info.pageUrl = root.value("html_url").toString();
    if (!info.pageUrl.startsWith("https://github.com/")) info.pageUrl = kReleasesPage;
    info.notes = root.value("body").toString();
    const QString arch = QSysInfo::currentCpuArchitecture() == "arm64" ? "aarch64" : "x86_64";
    for (const auto& value : root.value("assets").toArray()) {
        const auto asset = value.toObject();
        const QString name = asset.value("name").toString();
        const QString url = asset.value("browser_download_url").toString();
        if (!url.startsWith("https://github.com/")) continue;
        if (name.endsWith("-" + arch + ".AppImage")) {
            info.appImageUrl = url;
            info.appImageSize = asset.value("size").toInteger();
        } else if (name.endsWith("-" + arch + ".AppImage.sha256")) {
            info.checksumUrl = url;
        }
    }
    // Without a checksum the download cannot be checked, so it is not offered.
    if (info.checksumUrl.isEmpty()) info.appImageUrl.clear();
    return info;
}

QString replaceableAppImage() {
    const QString path = qEnvironmentVariable("APPIMAGE");
    if (path.isEmpty()) return {};
    const QFileInfo file(path);
    if (!file.isFile() || !file.isWritable() || !QFileInfo(file.absolutePath()).isWritable()) return {};
    return file.absoluteFilePath();
}

bool automaticUpdateChecksAllowed() {
#ifdef CECORE_NO_UPDATE_CHECK
    return false;
#else
    if (!qEnvironmentVariableIsEmpty("CE_NO_UPDATE_CHECK")) return false;
    const QString platform = QGuiApplication::platformName();
    return platform != "offscreen" && platform != "minimal";
#endif
}

bool automaticUpdateChecksEnabled() { return QSettings().value(kAutoKey, true).toBool(); }
void setAutomaticUpdateChecksEnabled(bool on) { QSettings().setValue(kAutoKey, on); }

UpdateChecker::UpdateChecker(QObject* parent)
    : QObject(parent), network_(new QNetworkAccessManager(this)) {}

void UpdateChecker::checkIfDue() {
    if (!automaticUpdateChecksAllowed() || !automaticUpdateChecksEnabled()) return;
    const auto last = QSettings().value(kLastCheckKey).toDateTime();
    if (last.isValid() && last.secsTo(QDateTime::currentDateTimeUtc()) < 24 * 3600) return;
    start(false);
}

void UpdateChecker::checkNow() { start(true); }

void UpdateChecker::start(bool userAsked) {
    if (reply_) {
        if (!userAsked) return;
        reply_->abort();
    }
    auto* reply = network_->get(request(QUrl(kLatestReleaseUrl)));
    reply_ = reply;
    connect(reply, &QNetworkReply::finished, this, [this, reply, userAsked]() {
        reply->deleteLater();
        if (reply->error() == QNetworkReply::OperationCanceledError && !userAsked) return;
        if (reply->error() != QNetworkReply::NoError) {
            if (userAsked) emit checkFailed(reply->errorString());
            return;
        }
        QSettings().setValue(kLastCheckKey, QDateTime::currentDateTimeUtc());
        const ReleaseInfo release = parseRelease(reply->readAll());
        if (release.version.isEmpty()) {
            if (userAsked) emit checkFailed(tr("GitHub's answer did not name a release."));
            return;
        }
        if (!versionNewer(release.version, currentVersion())) {
            if (userAsked) emit upToDate(release.version);
            return;
        }
        // A version the user chose to skip is not offered again on its own.
        if (!userAsked && QSettings().value(kSkippedKey).toString() == release.version) return;
        emit updateAvailable(release, userAsked);
    });
}

UpdateDialog::UpdateDialog(const ReleaseInfo& release, QWidget* parent)
    : QDialog(parent), release_(release), network_(new QNetworkAccessManager(this)) {
    setWindowTitle(tr("Update available"));
    setWindowIcon(icon(IconId::Update, IconTone::Accent));
    resize(560, 460);
    auto* layout = new QVBoxLayout(this);

    auto* head = new QHBoxLayout;
    auto* badge = new QLabel;
    badge->setPixmap(icon(IconId::Update, IconTone::Accent).pixmap(40, 40));
    head->addWidget(badge, 0, Qt::AlignTop);
    auto* title = new QLabel(tr("<b>Cheat Engine for Linux %1 is available.</b><br>You have %2.")
                                 .arg(release.version.toHtmlEscaped(), currentVersion()));
    title->setTextFormat(Qt::RichText);
    head->addWidget(title, 1);
    layout->addLayout(head);

    auto* notes = new QTextBrowser;
    notes->setOpenExternalLinks(true);
    notes->setMarkdown(release.notes.isEmpty() ? tr("No release notes.") : release.notes);
    layout->addWidget(notes, 1);

    status_ = new QLabel;
    status_->setProperty("secondary", true);
    status_->setWordWrap(true);
    progress_ = new QProgressBar;
    progress_->setVisible(false);
    layout->addWidget(progress_);
    layout->addWidget(status_);

    target_ = replaceableAppImage();
    const bool inPlace = !target_.isEmpty() && !release.appImageUrl.isEmpty();
    if (inPlace)
        status_->setText(tr("The new AppImage replaces %1 after its checksum is verified.")
                             .arg(QDir::toNativeSeparators(target_)));
    else if (!qEnvironmentVariableIsEmpty("APPIMAGE"))
        status_->setText(tr("This AppImage cannot be replaced from here (its folder is not writable, "
                            "or the release has no checked AppImage). Download it from the release page."));
    else
        status_->setText(tr("Installed from a package or built from source: install the new version "
                            "the same way, from the release page."));

    auto* buttons = new QDialogButtonBox;
    updateButton_ = buttons->addButton(inPlace ? tr("Update now") : tr("Open download page"),
                                       QDialogButtonBox::AcceptRole);
    updateButton_->setIcon(icon(inPlace ? IconId::Update : IconId::Go, IconTone::OnAccent));
    updateButton_->setProperty("primary", true);
    updateButton_->setDefault(true);
    skipButton_ = buttons->addButton(tr("Skip this version"), QDialogButtonBox::DestructiveRole);
    laterButton_ = buttons->addButton(tr("Later"), QDialogButtonBox::RejectRole);
    layout->addWidget(buttons);

    connect(skipButton_, &QPushButton::clicked, this, [this]() {
        QSettings().setValue(kSkippedKey, release_.version);
        reject();
    });
    connect(laterButton_, &QPushButton::clicked, this, [this]() {
        if (reply_) reply_->abort();
        reject();
    });
    connect(updateButton_, &QPushButton::clicked, this, [this, inPlace]() {
        if (!inPlace) {
            QDesktopServices::openUrl(QUrl(release_.pageUrl));
            accept();
            return;
        }
        startDownload();
    });
}

void UpdateDialog::fail(const QString& reason) {
    if (!partial_.isEmpty()) QFile::remove(partial_);
    progress_->setVisible(false);
    status_->setText(tr("The update failed: %1").arg(reason));
    updateButton_->setText(tr("Open download page"));
    updateButton_->setEnabled(true);
    disconnect(updateButton_, nullptr, this, nullptr);
    connect(updateButton_, &QPushButton::clicked, this, [this]() {
        QDesktopServices::openUrl(QUrl(release_.pageUrl));
        accept();
    });
    skipButton_->setEnabled(true);
}

void UpdateDialog::startDownload() {
    updateButton_->setEnabled(false);
    skipButton_->setEnabled(false);
    status_->setText(tr("Getting the checksum..."));
    auto* sums = network_->get(request(QUrl(release_.checksumUrl)));
    reply_ = sums;
    connect(sums, &QNetworkReply::finished, this, [this, sums]() {
        sums->deleteLater();
        if (sums->error() != QNetworkReply::NoError) { fail(sums->errorString()); return; }
        // "<hex digest>  <file name>"
        expectedSha_ = sums->readAll().trimmed().split(' ').value(0).toLower();
        if (expectedSha_.size() != 64) { fail(tr("the checksum file is not a SHA-256 sum")); return; }

        // The new file goes beside the old one (same file system), so putting
        // it in place is one rename.
        const QFileInfo target(target_);
        partial_ = target.absolutePath() + "/." + target.fileName() + ".update";
        QFile::remove(partial_);
        auto* file = new QFile(partial_, this);
        if (!file->open(QIODevice::WriteOnly)) { fail(file->errorString()); delete file; return; }
        auto* hash = new QCryptographicHash(QCryptographicHash::Sha256);
        progress_->setVisible(true);
        progress_->setRange(0, 0);
        status_->setText(tr("Downloading %1...").arg(release_.version));
        auto* download = network_->get(request(QUrl(release_.appImageUrl)));
        download->setReadBufferSize(1 << 20);
        reply_ = download;
        connect(download, &QNetworkReply::downloadProgress, this, [this](qint64 done, qint64 total) {
            if (total <= 0) total = release_.appImageSize;
            if (total > 0) { progress_->setRange(0, 1000); progress_->setValue(int(done * 1000 / total)); }
        });
        connect(download, &QNetworkReply::readyRead, this, [download, file, hash]() {
            const QByteArray chunk = download->readAll();
            hash->addData(chunk);
            file->write(chunk);
        });
        connect(download, &QNetworkReply::finished, this, [this, download, file, hash]() {
            download->deleteLater();
            const QByteArray rest = download->readAll();
            hash->addData(rest);
            file->write(rest);
            const bool written = file->flush() && file->error() == QFileDevice::NoError;
            file->close();
            file->deleteLater();
            const QByteArray digest = hash->result().toHex();
            delete hash;
            if (download->error() != QNetworkReply::NoError) { fail(download->errorString()); return; }
            if (!written) { fail(tr("could not write %1").arg(partial_)); return; }
            if (digest != expectedSha_) { fail(tr("the download does not match its SHA-256 checksum")); return; }
            finishDownload();
        });
    });
}

void UpdateDialog::finishDownload() {
    QFile::setPermissions(partial_, QFile::permissions(target_) | QFileDevice::ExeOwner |
                                        QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    // rename(2) replaces the old file atomically; the running copy keeps its
    // already open image until it exits.
    if (::rename(QFile::encodeName(partial_).constData(), QFile::encodeName(target_).constData()) != 0) {
        fail(QString::fromLocal8Bit(std::strerror(errno)));
        return;
    }
    partial_.clear();
    progress_->setRange(0, 1);
    progress_->setValue(1);
    status_->setText(tr("Updated to %1. Restart Cheat Engine to use it.").arg(release_.version));
    updateButton_->setText(tr("Restart now"));
    updateButton_->setIcon(icon(IconId::Refresh, IconTone::OnAccent));
    updateButton_->setEnabled(true);
    laterButton_->setText(tr("Restart later"));
    skipButton_->setVisible(false);
    disconnect(updateButton_, nullptr, this, nullptr);
    connect(updateButton_, &QPushButton::clicked, this, [this]() {
        accept();
        emit restartRequested();
    });
}

} // namespace ce::gui

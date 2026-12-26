#include "meetings/retry.h"

#include "meetings/firing.h"
#include "teamspeak/public_errors.h"
#include "teamspeak/public_errors_rare.h"

namespace gf {

bool isTemporaryConnectError(unsigned int error)
{
    switch (error) {
        case ERROR_failed_connection_initialisation:
        case ERROR_could_not_resolve_hostname:  // also while the network is not back yet after sleep
        case ERROR_connection_lost:
        case ERROR_server_invalid_id:
        case ERROR_server_is_shutting_down:
        case ERROR_server_shutdown:
            return true;
        default:
            return false;
    }
}

QString connectErrorText(unsigned int error)
{
    switch (error) {
        case ERROR_failed_connection_initialisation:
            return QString::fromUtf8("the server did not answer");
        case ERROR_could_not_resolve_hostname:
            return QString::fromUtf8("the server's address was not found");
        case ERROR_connection_lost:
            return QString::fromUtf8("the connection was lost");
        case ERROR_server_invalid_id:
            return QString::fromUtf8("the server is offline");
        case ERROR_server_is_shutting_down:
        case ERROR_server_shutdown:
            return QString::fromUtf8("the server is shutting down");
        case ERROR_server_invalid_password:
            return QString::fromUtf8("the server password is wrong");
        case ERROR_connect_failed_banned:
        case ERROR_ban_flooding:
            return QString::fromUtf8("you are banned from this server");
        case ERROR_server_maxclients_reached:
        case ERROR_client_protocol_limit_reached:
            return QString::fromUtf8("the server is full");
        case ERROR_client_could_not_validate_identity:
            return QString::fromUtf8("the server does not accept your identity, its security level may be too low");
        case ERROR_client_version_outdated:
            return QString::fromUtf8("the server needs a newer TeamSpeak version");
        default:
            return QString();
    }
}

Retry nextRetry(const QDateTime& startUtc, int retries, unsigned int error, const QDateTime& nowUtc)
{
    if (!startUtc.isValid() || nowUtc < startUtc || retries >= kMaxRetries || !isTemporaryConnectError(error))
        return Retry();
    const QDateTime at = nowUtc.addSecs(kRetryDelaySecs);
    if (startUtc.secsTo(at) >= kMissedGraceSecs)
        return Retry();
    return Retry{startUtc, at, retries + 1};
}

RetryAction decideRetry(const Retry& r, bool connected, const QDateTime& nowUtc)
{
    if (r.startUtc.secsTo(nowUtc) > kMissedGraceSecs)
        return RetryAction::GiveUp;
    return connected || nowUtc >= r.atUtc ? RetryAction::Execute : RetryAction::Wait;
}

} // namespace gf

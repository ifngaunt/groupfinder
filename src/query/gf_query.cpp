// C bridge (src/gf_query.h) -> QueryController on Qt's GUI thread.
#include "gf_query.h"

#include <atomic>

#include "common/guipost.h"
#include "common/ts3api.h"
#include "query/querycontroller.h"

namespace {
std::atomic<gf::QueryController*> g_query{nullptr};

template <class F>
void post(F fn)
{
    gf::postTo(g_query.load(), fn);
}
} // namespace

extern "C" {

void gf_query_init(const struct TS3Functions* funcs, const char* pluginID)
{
    if (g_query.load() || !QCoreApplication::instance() || !funcs)
        return;
    gf::ts3::setFunctions(funcs, QByteArray(pluginID ? pluginID : ""));
    auto* c = new gf::QueryController;
    gf::moveToGuiThread(c);
    g_query.store(c);
}

void gf_query_shutdown(void)
{
    if (gf::QueryController* c = g_query.exchange(nullptr))
        gf::deleteOnItsThread(c);  // windows must be gone before the DLL unloads
}

void gf_query_open_finder(void)
{
    post([](gf::QueryController* c) { c->openFinder(); });
}

void gf_query_on_group(uint64 schid, uint64 groupID, const char* name)
{
    const QString n = QString::fromUtf8(name ? name : "");
    post([schid, groupID, n](gf::QueryController* c) { c->onGroup(schid, groupID, n); });
}

void gf_query_on_groups_done(uint64 schid)
{
    post([schid](gf::QueryController* c) { c->onGroupsDone(schid); });
}

void gf_query_on_groups_requested(uint64 schid)
{
    post([schid](gf::QueryController* c) { c->onGroupsRequested(schid); });
}

void gf_query_on_groups_failed(uint64 schid, int problem)
{
    post([schid, problem](gf::QueryController* c) { c->onGroupsFailed(schid, problem); });
}

void gf_query_on_connect_status(uint64 schid, int newStatus)
{
    post([schid, newStatus](gf::QueryController* c) { c->onConnectStatus(schid, newStatus); });
}

int gf_query_on_server_error(uint64 schid, const char* errorMessage, unsigned int error, const char* returnCode)
{
    gf::QueryController* c = g_query.load();
    return c && c->onServerError(schid, QString::fromUtf8(errorMessage ? errorMessage : ""), error, QByteArray(returnCode)) ? 1 : 0;
}

int gf_query_same_name(const char* a, const char* b) { return gf::sameName(QString::fromUtf8(a), QString::fromUtf8(b)) ? 1 : 0; }

int gf_query_unsubscribed_channels(uint64 schid) { return gf::ts3::hasUnsubscribedChannels(schid) ? 1 : 0; }

} // extern "C"

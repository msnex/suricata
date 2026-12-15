/* Copyright (C) 2022 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

#include "../suricata-common.h"

#include "../detect.h"
#include "../detect-engine.h"
#include "../detect-engine-alert.h"
#include "../detect-parse.h"

#include "../util-unittest.h"
#include "../util-unittest-helper.h"

/**
 * \brief Tests that the reject action is correctly set in Packet->action
 */
static int TestDetectAlertPacketApplySignatureActions01(void)
{
#ifdef HAVE_LIBNET11
    uint8_t payload[] = "Hi all!";
    uint16_t length = sizeof(payload) - 1;
    Packet *p = UTHBuildPacketReal(
            (uint8_t *)payload, length, IPPROTO_TCP, "192.168.1.5", "192.168.1.1", 41424, 80);
    FAIL_IF_NULL(p);

    const char sig[] = "reject tcp any any -> any 80 (content:\"Hi all\"; sid:1; rev:1;)";
    FAIL_IF(UTHPacketMatchSig(p, sig) == 0);
    FAIL_IF_NOT(PacketTestAction(p, ACTION_REJECT_ANY));

    UTHFreePackets(&p, 1);
#endif /* HAVE_LIBNET11 */
    PASS;
}

/**
 * \brief Tests that the packet has the drop action correctly updated in Packet->action
 */
static int TestDetectAlertPacketApplySignatureActions02(void)
{
    uint8_t payload[] = "Hi all!";
    uint16_t length = sizeof(payload) - 1;
    Packet *p = UTHBuildPacketReal(
            (uint8_t *)payload, length, IPPROTO_TCP, "192.168.1.5", "192.168.1.1", 41424, 80);
    FAIL_IF_NULL(p);

    const char sig[] = "drop tcp any any -> any any (msg:\"sig 1\"; content:\"Hi all\"; sid:1;)";
    FAIL_IF(UTHPacketMatchSig(p, sig) == 0);
    FAIL_IF_NOT(PacketTestAction(p, ACTION_DROP));

    UTHFreePackets(&p, 1);
    PASS;
}

/** \brief matched segment is copied into the PacketAlert */
static int TestDetectAlertMatchData01(void)
{
    uint8_t payload[] = "Hi all!";
    uint16_t length = sizeof(payload) - 1;
    Packet *p = UTHBuildPacketReal(
            (uint8_t *)payload, length, IPPROTO_TCP, "192.168.1.5", "192.168.1.1", 41424, 80);
    FAIL_IF_NULL(p);

    DetectEngineSetStoreAlertMatchData(true, 4096, 8);
    const char sig[] = "alert tcp any any -> any any (msg:\"sig 1\"; content:\"Hi all\"; sid:1;)";
    FAIL_IF(UTHPacketMatchSig(p, sig) == 0);

    FAIL_IF_NOT(p->alerts.cnt == 1);
    const PacketAlert *pa = &p->alerts.alerts[0];
    FAIL_IF_NOT(pa->match_count == 1);
    FAIL_IF_NULL(pa->matches);
    const PacketAlertMatch *pm = &pa->matches[0];
    FAIL_IF_NOT(pm->match_len == 6);
    FAIL_IF_NOT(pm->data_len == 6);
    FAIL_IF_NULL(pm->data);
    FAIL_IF(memcmp(pm->data, "Hi all", 6) != 0);
    FAIL_IF_NOT(pm->offset == 0);
    FAIL_IF_NOT(pm->buffer_id == DETECT_SM_LIST_PMATCH);

    UTHFreePackets(&p, 1);
    DetectEngineSetStoreAlertMatchData(false, 0, 0);
    PASS;
}

/** \brief matched segment is truncated to the configured max size */
static int TestDetectAlertMatchData02(void)
{
    uint8_t payload[] = "Hi all!";
    uint16_t length = sizeof(payload) - 1;
    Packet *p = UTHBuildPacketReal(
            (uint8_t *)payload, length, IPPROTO_TCP, "192.168.1.5", "192.168.1.1", 41424, 80);
    FAIL_IF_NULL(p);

    DetectEngineSetStoreAlertMatchData(true, 4, 8);
    const char sig[] = "alert tcp any any -> any any (msg:\"sig 1\"; content:\"Hi all\"; sid:1;)";
    FAIL_IF(UTHPacketMatchSig(p, sig) == 0);

    FAIL_IF_NOT(p->alerts.cnt == 1);
    const PacketAlert *pa = &p->alerts.alerts[0];
    FAIL_IF_NOT(pa->match_count == 1);
    FAIL_IF_NULL(pa->matches);
    const PacketAlertMatch *pm = &pa->matches[0];
    FAIL_IF_NOT(pm->match_len == 6);
    FAIL_IF_NOT(pm->data_len == 4);
    FAIL_IF_NULL(pm->data);
    FAIL_IF(memcmp(pm->data, "Hi a", 4) != 0);

    UTHFreePackets(&p, 1);
    DetectEngineSetStoreAlertMatchData(false, 0, 0);
    PASS;
}

/** \brief all matched segments are stored, limited by matched-count */
static int TestDetectAlertMatchData03(void)
{
    const char sig[] =
            "alert tcp any any -> any any (msg:\"sig 1\"; content:\"Hi\"; content:\"all\"; sid:1;)";

    uint8_t payload[] = "Hi all!";
    uint16_t length = sizeof(payload) - 1;
    Packet *p = UTHBuildPacketReal(
            (uint8_t *)payload, length, IPPROTO_TCP, "192.168.1.5", "192.168.1.1", 41424, 80);
    FAIL_IF_NULL(p);

    DetectEngineSetStoreAlertMatchData(true, 4096, 8);
    FAIL_IF(UTHPacketMatchSig(p, sig) == 0);
    FAIL_IF_NOT(p->alerts.cnt == 1);
    const PacketAlert *pa = &p->alerts.alerts[0];
    FAIL_IF_NOT(pa->match_count == 2);
    FAIL_IF_NULL(pa->matches);
    FAIL_IF_NOT(pa->matches[0].match_len == 2);
    FAIL_IF_NOT(pa->matches[0].offset == 0);
    FAIL_IF_NULL(pa->matches[0].data);
    FAIL_IF(memcmp(pa->matches[0].data, "Hi", 2) != 0);
    FAIL_IF_NOT(pa->matches[1].match_len == 3);
    FAIL_IF_NOT(pa->matches[1].offset == 3);
    FAIL_IF_NULL(pa->matches[1].data);
    FAIL_IF(memcmp(pa->matches[1].data, "all", 3) != 0);
    UTHFreePackets(&p, 1);

    /* limit the number of stored segments to one */
    DetectEngineSetStoreAlertMatchData(true, 4096, 1);
    p = UTHBuildPacketReal(
            (uint8_t *)payload, length, IPPROTO_TCP, "192.168.1.5", "192.168.1.1", 41424, 80);
    FAIL_IF_NULL(p);
    FAIL_IF(UTHPacketMatchSig(p, sig) == 0);
    FAIL_IF_NOT(p->alerts.cnt == 1);
    pa = &p->alerts.alerts[0];
    FAIL_IF_NOT(pa->match_count == 1);
    FAIL_IF_NULL(pa->matches);
    FAIL_IF_NOT(pa->matches[0].match_len == 2);
    UTHFreePackets(&p, 1);

    DetectEngineSetStoreAlertMatchData(false, 0, 0);
    PASS;
}

/**
 * \brief Registers Detect Engine Alert unit tests
 */
void DetectEngineAlertRegisterTests(void)
{
    UtRegisterTest("TestDetectAlertPacketApplySignatureActions01",
            TestDetectAlertPacketApplySignatureActions01);
    UtRegisterTest("TestDetectAlertPacketApplySignatureActions02",
            TestDetectAlertPacketApplySignatureActions02);
    UtRegisterTest("TestDetectAlertMatchData01", TestDetectAlertMatchData01);
    UtRegisterTest("TestDetectAlertMatchData02", TestDetectAlertMatchData02);
    UtRegisterTest("TestDetectAlertMatchData03", TestDetectAlertMatchData03);
}

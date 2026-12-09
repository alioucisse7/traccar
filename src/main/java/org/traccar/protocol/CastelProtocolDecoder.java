/*
 * Copyright 2015 - 2024 Anton Tananaev (anton@traccar.org)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.traccar.protocol;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.ByteBufUtil;
import io.netty.buffer.Unpooled;
import io.netty.channel.Channel;
import org.traccar.BaseProtocolDecoder;
import org.traccar.session.DeviceSession;
import org.traccar.NetworkMessage;
import org.traccar.Protocol;
import org.traccar.helper.BitUtil;
import org.traccar.helper.Checksum;
import org.traccar.helper.DateBuilder;
import org.traccar.helper.ObdDecoder;
import org.traccar.helper.UnitsConverter;
import org.traccar.model.CellTower;
import org.traccar.model.Network;
import org.traccar.model.Position;

import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class CastelProtocolDecoder extends BaseProtocolDecoder {

    private static final Map<Integer, Integer> PID_LENGTH_MAP = new HashMap<>();
    private static final Set<Integer> FLOAT_PIDS = new HashSet<>();
    private static final Set<Integer> SIGNED_PIDS = new HashSet<>();
    private static final Map<Integer, String> PASSENGER_DTCS = new HashMap<>();
    private static final Map<Integer, String> COMMERCIAL_DTCS = new HashMap<>();


    static {
        // --- 1. Standard OBD-II PIDs (Default Baseline) ---
        int[] l1 = {
            0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0b, 0x0d,
            0x0e, 0x0f, 0x11, 0x12, 0x13, 0x1c, 0x1d, 0x1e, 0x2c,
            0x2d, 0x2e, 0x2f, 0x30, 0x33, 0x43, 0x45, 0x46,
            0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x51, 0x52,
            0x5a
        };
        int[] l2 = {
            0x02, 0x03, 0x0a, 0x0c, 0x10, 0x14, 0x15, 0x16,
            0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1f, 0x21, 0x22,
            0x23, 0x31, 0x32, 0x3c, 0x3d, 0x3e, 0x3f, 0x42,
            0x44, 0x4d, 0x4e, 0x50, 0x53, 0x54, 0x55, 0x56,
            0x57, 0x58, 0x59
        };
        int[] l4 = {
            0x00, 0x01, 0x20, 0x24, 0x25, 0x26, 0x27, 0x28,
            0x29, 0x2a, 0x2b, 0x34, 0x35, 0x36, 0x37, 0x38,
            0x39, 0x3a, 0x3b, 0x40, 0x41, 0x4f
        };

        for (int i : l1) PID_LENGTH_MAP.put(i, 1);
        for (int i : l2) PID_LENGTH_MAP.put(i, 2);
        for (int i : l4) PID_LENGTH_MAP.put(i, 4);

        // --- 2. COMMERCIAL VEHICLE PIDs (Source: Rev 1.18 PDF) ---
        // Overrides standard OBD if conflict exists (e.g., 0x54)
        
        // Generated from the vendor spec "PIDs for Commercial Vehicle" Rev 1.18 (506 PIDs),
        // merged with the PIDs already listed here. A PID missing from this map makes
        // decodeObd stop, losing every PID after it in the frame.
        int[] commL1 = {
            0x0045, 0x0046, 0x0051, 0x0054, 0x0056, 0x005c, 0x006e, 0x0200,
            0x0201, 0x0208, 0x0209, 0x020f, 0x022e, 0x022f, 0x023b, 0x023c,
            0x0253, 0x0254, 0x0255, 0x0256, 0x0257, 0x0258, 0x0259, 0x025a,
            0x0383, 0x03c6, 0x03c7, 0x03c8, 0x03d0, 0x04d5, 0x059d, 0x05cb,
            0x0661, 0x068b, 0x06e1, 0x0980, 0x0b9a, 0x0ba3, 0x1081, 0x1082,
            0x1083, 0x1084, 0x1091, 0x1092, 0x10a1, 0x10a2, 0x10d0, 0x1110,
            0x1180, 0x1191, 0x1192, 0x1193, 0x1194, 0x11a0, 0x11b0, 0x11c0,
            0x11d0, 0x11e0, 0x11f0, 0x1200, 0x1210, 0x1221, 0x1222, 0x1223,
            0x1224, 0x1231, 0x1232, 0x1240, 0x1260, 0x1270, 0x1281, 0x1282,
            0x1291, 0x1292, 0x1293, 0x12a0, 0x12b1, 0x12b2, 0x12b3, 0x12b4,
            0x12c1, 0x12c2, 0x12c3, 0x12d1, 0x12d2, 0x12d3, 0x12f0, 0x1300,
            0x1311, 0x1312, 0x1313, 0x1314, 0x1321, 0x1322, 0x1323, 0x1324,
            0x1330, 0x1340, 0x1350, 0x1360, 0x1371, 0x1372, 0x1373, 0x1381,
            0x1382, 0x1391, 0x1392, 0x1393, 0x1394, 0x13a1, 0x13a2, 0x13a3,
            0x13a4, 0x13b0, 0x13c0, 0x13d1, 0x13d2, 0x13e0, 0x13f1, 0x13f2,
            0x13f3, 0x13f4, 0x1401, 0x1402, 0x1403, 0x1411, 0x1412, 0x1421,
            0x1422, 0x1423, 0x1431, 0x1432, 0x1440, 0x1450, 0x1460, 0x1471,
            0x1472, 0x1473, 0x1474, 0x1475, 0x1480, 0x14a0, 0x1500, 0x1530,
            0x1540, 0x1551, 0x1552, 0x1553, 0x1554, 0x1555, 0x1556, 0x1557,
            0x1558, 0x1560, 0x1570, 0x1580, 0x1591, 0x1592, 0x1593, 0x1594,
            0x1595, 0x1596, 0x1597, 0x1598, 0x15b0, 0x15c0, 0x1600, 0x1610,
            0x1620, 0x1650, 0x1660, 0x1690, 0x16c0, 0x16d0, 0x16e0, 0x16f0,
            0x1791, 0x1792, 0x1793, 0x1794, 0x1795, 0x1796, 0x17a0, 0x17c0,
            0x17d0, 0x1810, 0x1861, 0x1862, 0x1863, 0x1864, 0x1865, 0x1866,
            0x1867, 0x1868, 0x18b1, 0x18b2, 0x18b3, 0x18c1, 0x18c2, 0x18c3,
            0x18c4, 0x18c5, 0x18c6, 0x1961, 0x1962, 0x1963, 0x1964, 0x1971,
            0x1972, 0x1973, 0x1974, 0x1975, 0x19a1, 0x19a2, 0x19a3, 0x19a4,
            0x19a5, 0x19a6, 0x19a7, 0x19a8, 0x19b1, 0x19b2, 0x19b3, 0x19b4,
            0x19b5, 0x19b6, 0x19b7, 0x19b8, 0x1d11, 0x1d12, 0x1d13, 0x1d14,
            0x1d15, 0x1d16, 0x1d17, 0x1d18, 0x1d19, 0x1d1a, 0x1d1b, 0x1d1c,
            0x1fb1, 0x1fb2, 0x1fb3, 0x1fc1, 0x1fc2, 0x1fc3, 0x1fd1, 0x1fd2,
            0x1fd3, 0x1fd4, 0x3001, 0x3002, 0x3006, 0x3007, 0x3009, 0x300a,
            0x300b, 0x300e, 0x300f, 0x3010, 0x3011, 0x3012, 0x3013, 0x3014,
            0x3015, 0x3016, 0x3044, 0x3045, 0x3046, 0x3049, 0x3101, 0x3104,
            0x3105, 0x3109
        };

        int[] commL2 = {
            0x0034, 0x005e, 0x0064, 0x0065, 0x0066, 0x0069, 0x006a, 0x00a1,
            0x00ad, 0x00ae, 0x00af, 0x00b0, 0x00ba, 0x00be, 0x0203, 0x059c,
            0x0bfd, 0x0c47, 0x0c48, 0x0c49, 0x0c4e, 0x0c4f, 0x10f0, 0x1100,
            0x1140, 0x14b0, 0x14d0, 0x14e0, 0x15a0, 0x16a0, 0x1710, 0x1780,
            0x17e0, 0x1980, 0x1a00, 0x1a10, 0x1a60, 0x1ba0, 0x1bb0, 0x1bc0,
            0x1bd0, 0x1be0, 0x1bf0, 0x1d20, 0x1d30, 0x1d40, 0x3036, 0x3037,
            0x3038, 0x3039, 0x303a, 0x303b, 0x303c, 0x3041, 0x3102, 0x3103,
            0x3260, 0x9ffe
        };

        int[] commL4 = {
            0x0016, 0x001d, 0x0026, 0x005b, 0x0060, 0x0062, 0x006b, 0x006d,
            0x006f, 0x0070, 0x0084, 0x00a8, 0x00b1, 0x00b6, 0x00b7, 0x00b8,
            0x00b9, 0x00ec, 0x00f4, 0x00f5, 0x00f7, 0x00f8, 0x00f9, 0x00fa,
            0x0392, 0x0395, 0x0396, 0x03ce, 0x03e9, 0x03ea, 0x03eb, 0x03ec,
            0x03ed, 0x03ee, 0x0404, 0x0405, 0x046e, 0x0664, 0x0665, 0x0d1d,
            0x10e0, 0x1120, 0x1130, 0x1150, 0x1160, 0x1170, 0x1250, 0x12e0,
            0x1490, 0x14c0, 0x14f0, 0x1510, 0x1520, 0x15d0, 0x15e0, 0x15f0,
            0x1630, 0x1640, 0x1670, 0x1680, 0x16b0, 0x1700, 0x1720, 0x1730,
            0x1740, 0x1750, 0x1760, 0x1770, 0x17b0, 0x17f0, 0x1820, 0x1830,
            0x1840, 0x1850, 0x1870, 0x1880, 0x1890, 0x18a0, 0x18d0, 0x18e0,
            0x18f0, 0x1900, 0x1910, 0x1920, 0x1930, 0x1940, 0x1950, 0x1990,
            0x19c0, 0x19d0, 0x19e0, 0x19f0, 0x1a40, 0x1a50, 0x1a70, 0x1a80,
            0x1a90, 0x1aa0, 0x1ab0, 0x1ac0, 0x1ad0, 0x1ae0, 0x1af0, 0x1b00,
            0x1b10, 0x1b20, 0x1b30, 0x1b40, 0x1b50, 0x1b60, 0x1b70, 0x1b80,
            0x1b90, 0x1e40, 0x1e50, 0x1e60, 0x1e70, 0x1eb0, 0x1ec0, 0x1f40,
            0x1f50, 0x1f60, 0x1f70, 0x1f80, 0x1f90, 0x1fa0, 0x3003, 0x3004,
            0x3005, 0x3008, 0x300c, 0x300d, 0x3017, 0x3018, 0x3019, 0x301a,
            0x301b, 0x301c, 0x301d, 0x301e, 0x301f, 0x3020, 0x3021, 0x3022,
            0x3023, 0x3024, 0x3025, 0x3026, 0x3027, 0x3028, 0x3029, 0x302a,
            0x302b, 0x302c, 0x302d, 0x302e, 0x302f, 0x3030, 0x3031, 0x3032,
            0x3033, 0x3034, 0x3035, 0x303d, 0x303e, 0x303f, 0x3040, 0x3042,
            0x3043, 0x3047, 0x3048, 0x304a, 0x3106, 0x3107, 0x3108
        };

        for (int i : commL1) PID_LENGTH_MAP.put(i, 1);
        for (int i : commL2) PID_LENGTH_MAP.put(i, 2);
        for (int i : commL4) PID_LENGTH_MAP.put(i, 4);

        // --- 3. PASSENGER CAR PIDs (Source: Rev 1.06 PDF) ---
        // 1-Byte Passenger PIDs
        int[] passL1 = {
            0x2104, 0x2105, 0x2106, 0x2107, 0x2108, 0x2109, 0x210b, 0x210d, 
            0x210e, 0x210f, 0x2111, 0x2112, 0x2113, 0x211c, 0x211d, 0x211e, 
            0x212c, 0x212d, 0x212e, 0x212f, 0x2130, 0x2133, 0x2143, 0x2145, 
            0x2146, 0x2147, 0x2148, 0x2149, 0x214a, 0x214b, 0x214c, 0x2151, 
            0x2152, 0x215a, 0x215b, 0x215c, 0x2161, 0x2162
        };
        // 2-Byte Passenger PIDs
        int[] passL2 = {
            0x2102, 0x2103, 0x210a, 0x210c, 0x2110, 0x2114, 0x2115, 0x2116,
            0x2117, 0x2118, 0x2119, 0x211a, 0x211b, 0x211f, 0x2121, 0x2122, 
            0x2123, 0x2131, 0x2132, 0x213c, 0x213d, 0x213e, 0x213f, 0x2142, 
            0x2144, 0x214d, 0x214e, 0x2150, 0x2153, 0x2154, 0x2155, 0x2156,
            0x2157, 0x2158, 0x2159, 0x215d, 0x215e, 0x2163, 0x219d
        };
        // 4-Byte Passenger PIDs
        int[] passL4 = {
            0x2100, 0x2101, 0x2120, 0x2124, 0x2125, 0x2126, 0x2127, 0x2128,
            0x2129, 0x212a, 0x212b, 0x2134, 0x2135, 0x2136, 0x2137, 0x2138,
            0x2139, 0x213a, 0x213b, 0x2140, 0x2141, 0x214f, 0x215f, 0x2160, 
            0x2164, 0x2167, 0x21a4, 0x21a6
        };

        for (int i : passL1) PID_LENGTH_MAP.put(i, 1);
        for (int i : passL2) PID_LENGTH_MAP.put(i, 2);
        for (int i : passL4) PID_LENGTH_MAP.put(i, 4);

        // Special Long PIDs
        PID_LENGTH_MAP.put(0x2166, 8);
        PID_LENGTH_MAP.put(0x2168, 8);
        PID_LENGTH_MAP.put(0x2187, 8);
        PID_LENGTH_MAP.put(0x2185, 10);
        PID_LENGTH_MAP.put(0x217f, 13);
        PID_LENGTH_MAP.put(0x9fff, 8); // Commercial "Ready State"
        PID_LENGTH_MAP.put(0x215E, 2); // Passenger Fuel Rate

        // Commercial PIDs the spec types as Float: IEEE-754, little-endian.
        // Reading them as integers stored the bit pattern, e.g. io917 (0x0395,
        // high-resolution odometer) came out as 1217232414 for 289776.94 km.
        int[] commFloat = {
            0x0016, 0x001d, 0x0026, 0x005b, 0x0060, 0x0062, 0x006b, 0x006f,
            0x0070, 0x0084, 0x00a8, 0x00b1, 0x00b6, 0x00b7, 0x00b8, 0x00b9,
            0x00ec, 0x00f4, 0x00f5, 0x00f7, 0x00f8, 0x00fa, 0x0395, 0x0396,
            0x03ce, 0x03e9, 0x03ea, 0x03eb, 0x03ec, 0x03ed, 0x03ee, 0x0404,
            0x0405, 0x046e, 0x0664, 0x0665, 0x0d1d, 0x10e0, 0x1150, 0x1160,
            0x1170, 0x1250, 0x1510, 0x15f0, 0x1630, 0x1640, 0x1680, 0x16b0,
            0x1700, 0x1720, 0x1730, 0x1740, 0x1750, 0x1760, 0x1770, 0x17b0,
            0x17f0, 0x1820, 0x1830, 0x1840, 0x1850, 0x1870, 0x1880, 0x1890,
            0x18a0, 0x18d0, 0x18e0, 0x18f0, 0x1900, 0x1910, 0x1920, 0x1930,
            0x1940, 0x1950, 0x1990, 0x19c0, 0x19d0, 0x19e0, 0x19f0, 0x1a40,
            0x1a50, 0x1a70, 0x1a80, 0x1a90, 0x1aa0, 0x1ab0, 0x1ac0, 0x1ad0,
            0x1ae0, 0x1af0, 0x1b00, 0x1b10, 0x1b60, 0x1b70, 0x1b80, 0x1b90,
            0x1f40, 0x1f50, 0x1f60, 0x1f70, 0x1f80, 0x1fa0, 0x3003, 0x3004,
            0x3005, 0x3008, 0x300c, 0x300d, 0x3017, 0x3018, 0x3019, 0x301a,
            0x301b, 0x301c, 0x301d, 0x301e, 0x301f, 0x3020, 0x3021, 0x3022,
            0x3023, 0x3024, 0x3025, 0x3026, 0x3027, 0x3028, 0x3029, 0x302a,
            0x302b, 0x302c, 0x302d, 0x302e, 0x302f, 0x3030, 0x3031, 0x3032,
            0x3033, 0x3034, 0x3035, 0x303d, 0x303e, 0x303f, 0x3040, 0x3042,
            0x3043, 0x3047, 0x3048
        };
        // Commercial PIDs the spec types as signed (S8, S16, S32)
        int[] commSigned = {
            0x006e, 0x0200, 0x0201, 0x0980, 0x11e0, 0x1650, 0x17d0,
            0x0034, 0x0065, 0x0069, 0x00ad, 0x00ae, 0x00af, 0x00b0, 0x059c,
            0x0392, 0x14f0, 0x15d0
        };
        for (int i : commFloat) FLOAT_PIDS.add(i);
        for (int i : commSigned) SIGNED_PIDS.add(i);
    }

    static {
        // ==========================================
        // 1. VOITURES (OBD-II Standard) - Français
        // ==========================================
        
        // --- Moteur / Air / Carburant (P01xx - P02xx) ---
        PASSENGER_DTCS.put(0x0100, "Panne du circuit de débit d'air massique ou volumique");
        PASSENGER_DTCS.put(0x0101, "Problème de plage/performance du débit d'air massique");
        PASSENGER_DTCS.put(0x0105, "Panne du circuit de pression absolue du collecteur");
        PASSENGER_DTCS.put(0x0110, "Panne du circuit de température d'air d'admission");
        PASSENGER_DTCS.put(0x0115, "Panne du circuit de température du liquide de refroidissement");
        PASSENGER_DTCS.put(0x0120, "Panne du circuit du capteur de position du papillon");
        PASSENGER_DTCS.put(0x0130, "Panne du circuit de la sonde O2 (Banc 1 Capteur 1)");
        PASSENGER_DTCS.put(0x0171, "Système trop pauvre (Banc 1) - Vérifier fuite d'air");
        PASSENGER_DTCS.put(0x0172, "Système trop riche (Banc 1) - Vérifier injecteurs");
        PASSENGER_DTCS.put(0x0200, "Panne du circuit d'injecteur (Général)");
        PASSENGER_DTCS.put(0x0201, "Panne du circuit d'injecteur - Cylindre 1");
        PASSENGER_DTCS.put(0x0230, "Panne du circuit primaire de pompe à carburant");

        // --- Allumage & Ratés (P03xx) ---
        PASSENGER_DTCS.put(0x0300, "Ratés d'allumage aléatoires/multiples détectés");
        PASSENGER_DTCS.put(0x0301, "Ratés d'allumage - Cylindre 1");
        PASSENGER_DTCS.put(0x0302, "Ratés d'allumage - Cylindre 2");
        PASSENGER_DTCS.put(0x0303, "Ratés d'allumage - Cylindre 3");
        PASSENGER_DTCS.put(0x0304, "Ratés d'allumage - Cylindre 4");
        PASSENGER_DTCS.put(0x0325, "Panne du circuit du capteur de cliquetis 1");
        PASSENGER_DTCS.put(0x0335, "Panne du circuit du capteur de vilebrequin A");
        PASSENGER_DTCS.put(0x0340, "Panne du circuit du capteur d'arbre à cames A");

        // --- Émissions & Catalyseur (P04xx) ---
        PASSENGER_DTCS.put(0x0400, "Dysfonctionnement du débit EGR");
        PASSENGER_DTCS.put(0x0420, "Efficacité du système catalyseur inférieure au seuil");
        PASSENGER_DTCS.put(0x0440, "Dysfonctionnement du système EVAP (Vapeurs essence)");
        PASSENGER_DTCS.put(0x0442, "Fuite détectée dans le système EVAP (Petite fuite)");

        // --- Vitesse & Ralenti (P05xx) ---
        PASSENGER_DTCS.put(0x0500, "Panne du capteur de vitesse du véhicule");
        PASSENGER_DTCS.put(0x0505, "Défaut du système de contrôle de ralenti");
        PASSENGER_DTCS.put(0x0560, "Tension du système anormale");
        PASSENGER_DTCS.put(0x0562, "Tension du système trop basse (Batterie/Alternateur)");

        // --- Transmission (P07xx) ---
        PASSENGER_DTCS.put(0x0700, "Dysfonctionnement du système de commande de transmission");
        PASSENGER_DTCS.put(0x0720, "Panne du circuit de capteur de vitesse de sortie");
        PASSENGER_DTCS.put(0x0730, "Rapport de démultiplication incorrect");

        // --- Carrosserie / Sécurité (Codes B) ---
        PASSENGER_DTCS.put(0x8001, "Défaut déploiement Airbag conducteur"); // B0001
        PASSENGER_DTCS.put(0x8010, "Défaut déploiement Airbag passager"); // B0010
        PASSENGER_DTCS.put(0x8020, "Défaut déploiement Airbag latéral gauche"); // B0020

        // --- Châssis & Freins (Codes C) ---
        PASSENGER_DTCS.put(0x4001, "Vanne de contrôle de traction A"); // C0001
        PASSENGER_DTCS.put(0x4035, "Capteur vitesse roue avant gauche"); // C0035
        PASSENGER_DTCS.put(0x4040, "Contacteur de pédale de frein A"); // C0040

        // --- Communication Réseau (Codes U) ---
        PASSENGER_DTCS.put(0xC001, "Bus de communication CAN haute vitesse"); // U0001
        PASSENGER_DTCS.put(0xC100, "Perte de communication avec ECM/PCM A"); // U0100
        PASSENGER_DTCS.put(0xC101, "Perte de communication avec TCM (Transmission)"); // U0101
        PASSENGER_DTCS.put(0xC121, "Perte de communication avec module ABS"); // U0121


        // ==========================================
        // 2. VÉHICULES COMMERCIAUX / POIDS LOURDS (J1939 SPN) - Français
        // ==========================================
        
        // --- Fluides & Pressions Critiques ---
        COMMERCIAL_DTCS.put(94, "Pression d'alimentation carburant");
        COMMERCIAL_DTCS.put(96, "Niveau de carburant");
        COMMERCIAL_DTCS.put(97, "Eau dans le carburant");
        COMMERCIAL_DTCS.put(98, "Niveau d'huile moteur");
        COMMERCIAL_DTCS.put(100, "Pression d'huile moteur");
        COMMERCIAL_DTCS.put(101, "Pression du carter");
        COMMERCIAL_DTCS.put(102, "Pression du collecteur d'admission (Turbo)");
        COMMERCIAL_DTCS.put(111, "Niveau de liquide de refroidissement");

        // --- Températures ---
        COMMERCIAL_DTCS.put(105, "Température collecteur d'admission");
        COMMERCIAL_DTCS.put(110, "Température liquide de refroidissement");
        COMMERCIAL_DTCS.put(173, "Température gaz d'échappement");
        COMMERCIAL_DTCS.put(174, "Température carburant");
        COMMERCIAL_DTCS.put(175, "Température huile moteur");
        COMMERCIAL_DTCS.put(177, "Température huile transmission");

        // --- Électrique ---
        COMMERCIAL_DTCS.put(114, "Courant net de la batterie");
        COMMERCIAL_DTCS.put(158, "Tension batterie (Après contact)");
        COMMERCIAL_DTCS.put(167, "Tension système de charge (Alternateur)");
        COMMERCIAL_DTCS.put(168, "Tension batterie / Entrée alimentation");

        // --- Moteur & Opération ---
        COMMERCIAL_DTCS.put(27, "Position vanne EGR");
        COMMERCIAL_DTCS.put(84, "Vitesse du véhicule (Roues)");
        COMMERCIAL_DTCS.put(91, "Position pédale accélérateur");
        COMMERCIAL_DTCS.put(92, "Charge moteur (%)");
        COMMERCIAL_DTCS.put(190, "Régime moteur (RPM)");
        COMMERCIAL_DTCS.put(247, "Heures totales fonctionnement moteur");
        
        // --- Freins & Sécurité ---
        COMMERCIAL_DTCS.put(563, "Système ABS Actif");
        COMMERCIAL_DTCS.put(597, "Contacteur de frein");
        COMMERCIAL_DTCS.put(1086, "Pression d'air (Stationnement/Remorque)");
        
        // --- Défauts Système Communs ---
        COMMERCIAL_DTCS.put(625, "Erreur liaison de données (Bus CAN)");
        COMMERCIAL_DTCS.put(1231, "Erreur liaison de données J1939");
        COMMERCIAL_DTCS.put(2000, "Défaut processeur ECU");
    }

    public CastelProtocolDecoder(Protocol protocol) {
        super(protocol);
    }

    // ... Standard Castel Protocol Constants ...
    public static final short MSG_SC_LOGIN = 0x1001;
    public static final short MSG_SC_LOGIN_RESPONSE = (short) 0x9001;
    public static final short MSG_SC_LOGOUT = 0x1002;
    public static final short MSG_SC_HEARTBEAT = 0x1003;
    public static final short MSG_SC_HEARTBEAT_RESPONSE = (short) 0x9003;
    public static final short MSG_SC_GPS = 0x4001;
    public static final short MSG_SC_PID_DATA = 0x4002;
    public static final short MSG_SC_G_SENSOR = 0x4003;
    public static final short MSG_SC_SUPPORTED_PID = 0x4004;
    public static final short MSG_SC_OBD_DATA = 0x4005;
    public static final short MSG_SC_DTCS_PASSENGER = 0x4006;
    public static final short MSG_SC_DTCS_COMMERCIAL = 0x400B;
    public static final short MSG_SC_ALARM = 0x4007;
    public static final short MSG_SC_ALARM_RESPONSE = (short) 0xC007;
    public static final short MSG_SC_CELL = 0x4008;
    public static final short MSG_SC_GPS_SLEEP = 0x4009;
    public static final short MSG_SC_FUEL = 0x400E;
    public static final short MSG_SC_COMPREHENSIVE = 0x401F;
    public static final short MSG_SC_AGPS_REQUEST = 0x5101;
    public static final short MSG_SC_SET_RESPONSE = (short) 0xA001;
    public static final short MSG_SC_QUERY_RESPONSE = (short) 0xA002;
    public static final short MSG_SC_CURRENT_LOCATION = (short) 0xB001;
    public static final short MSG_SC_SWITCH_RESPONSE = (short) 0xB004;

    public static final short MSG_CC_LOGIN = 0x4001;
    public static final short MSG_CC_LOGIN_RESPONSE = (short) 0x8001;
    public static final short MSG_CC_HEARTBEAT = 0x4206;
    public static final short MSG_CC_PETROL_CONTROL = 0x4583;
    public static final short MSG_CC_HEARTBEAT_RESPONSE = (short) 0x8206;

    private Position readPosition(DeviceSession deviceSession, ByteBuf buf) {

        Position position = new Position(getProtocolName());
        position.setDeviceId(deviceSession.getDeviceId());

        DateBuilder dateBuilder = new DateBuilder()
                .setDateReverse(buf.readUnsignedByte(), buf.readUnsignedByte(), buf.readUnsignedByte())
                .setTime(buf.readUnsignedByte(), buf.readUnsignedByte(), buf.readUnsignedByte());
        position.setTime(dateBuilder.getDate());

        double lat = buf.readUnsignedIntLE() / 3600000.0;
        double lon = buf.readUnsignedIntLE() / 3600000.0;
        position.setSpeed(UnitsConverter.knotsFromCps(buf.readUnsignedShortLE()));
        position.setCourse(buf.readUnsignedShortLE() * 0.1);

        int flags = buf.readUnsignedByte();
        if ((flags & 0x02) == 0) {
            lat = -lat;
        }
        if ((flags & 0x01) == 0) {
            lon = -lon;
        }
        position.setLatitude(lat);
        position.setLongitude(lon);
        position.setValid((flags & 0x0C) > 0);
        position.set(Position.KEY_SATELLITES, flags >> 4);

        return position;
    }

    // The message content: from the reader index to the CRC and "\r\n".
    private static String contentHex(ByteBuf buf) {
        int length = buf.writerIndex() - 4 - buf.readerIndex();
        return length > 0 ? ByteBufUtil.hexDump(buf, buf.readerIndex(), length) : "";
    }

    private Position createPosition(DeviceSession deviceSession) {
        Position position = new Position(getProtocolName());
        position.setDeviceId(deviceSession.getDeviceId());
        getLastLocation(position, null);
        return position;
    }

    // --- CRITICAL FIX: UPDATED decodeObd METHOD ---
    private void decodeObd(Position position, ByteBuf buf, boolean groups) {

        int count = buf.readUnsignedByte();

        int[] pids = new int[count];
        for (int i = 0; i < count; i++) {
            // FIX: Removed "& 0xff" masking to allow 2-byte PIDs (e.g. 0x2103)
            pids[i] = buf.readUnsignedShortLE();
        }

        if (groups) {
            buf.readUnsignedByte(); // group count
            buf.readUnsignedByte(); // group size
        }

        for (int i = 0; i < count; i++) {
            int value = 0;

            // Safety: If we don't know the PID length, we must stop or the stream breaks.
            if (!PID_LENGTH_MAP.containsKey(pids[i])) {
                return;
            }

            int length = PID_LENGTH_MAP.get(pids[i]);

            if (length == 4 && FLOAT_PIDS.contains(pids[i])) {
                int bits = buf.readIntLE();
                float f = Float.intBitsToFloat(bits);
                if (bits == -1 || Float.isNaN(f) || Float.isInfinite(f)) continue;
                // Via Float.toString so the double is 289776.94, not 289776.9375
                position.set(Position.PREFIX_IO + pids[i], Double.parseDouble(Float.toString(f)));
                continue;
            }

            // 1. READ THE VALUE
            boolean signed = SIGNED_PIDS.contains(pids[i]);
            // All-ones means "not available" for unsigned PIDs only. For signed
            // ones it is -1, a real reading (coolant at -1 C).
            if (length == 1) {
                value = buf.readUnsignedByte();
                if (signed) {
                    value = (byte) value;
                } else if (value == 0xFF) {
                    continue;
                }
            } else if (length == 2) {
                value = buf.readUnsignedShortLE();
                if (signed) {
                    value = (short) value;
                } else if (value == 0xFFFF) {
                    continue;
                }
            } else if (length == 4) {
                value = buf.readIntLE();
                if (!signed && value == -1) continue; // 0xFFFFFFFF, not available
                if (!signed && value < 0) {
                    position.set(Position.PREFIX_IO + pids[i], value & 0xFFFFFFFFL);
                    continue;
                }
            } else {
                // If data is too long (e.g. 8 bytes or strings), skip it.
                // We cannot save these as simple IO numbers.
                buf.skipBytes(length);
                continue; 
            }

            // 2. SAVE THE DATA (The "Force IO" Fix)
            // First, try to see if Traccar knows a standard name for it (like "rpm")
            Map.Entry<String, Object> entry = ObdDecoder.decodeData(pids[i], value, false);
            
            if (entry != null) {
                
                position.add(entry);
            } else {
                // It's a Commercial/Unknown PID, FORCE it to appear as io[PID]
                // This ensures io247, io224, etc. appear in your attributes
                position.set(Position.PREFIX_IO + pids[i], value);
            }
        }
    }

    private void decodeStat(Position position, ByteBuf buf) {
        buf.readUnsignedIntLE(); // ACC ON time
        buf.readUnsignedIntLE(); // UTC time
        position.set(Position.KEY_ODOMETER, buf.readUnsignedIntLE());
        position.set(Position.KEY_ODOMETER_TRIP, buf.readUnsignedIntLE());
        position.set(Position.KEY_FUEL_CONSUMPTION, buf.readUnsignedIntLE());
        
        // FIX 1: Capture Trip Fuel (was previously skipped)
        // Value is in 0.01L units. We save it as "tripFuel" attribute.
        position.set("tripFuel", buf.readUnsignedShortLE() * 0.01); 

        long state = buf.readUnsignedIntLE();
        
        // FIX 2: Add Driver Behavior Alarms
        // VSTATE S0 (Byte 0)
        position.addAlarm(BitUtil.check(state, 4) ? Position.ALARM_ACCELERATION : null);
        position.addAlarm(BitUtil.check(state, 5) ? Position.ALARM_BRAKING : null);
        position.addAlarm(BitUtil.check(state, 6) ? Position.ALARM_IDLE : null);
        position.addAlarm(BitUtil.check(state, 3) ? Position.ALARM_CORNERING : null);// Added Sharp Turn [cite: 331]
        
        // VSTATE S1 (Byte 1, shifted by 8 bits)
        // Bit 2 of Byte 1 = Bit 10 total. (0-7 is byte 0, 8-15 is byte 1)
        position.addAlarm(BitUtil.check(state, 8 + 2) ? Position.ALARM_LANE_CHANGE : null);// Added Quick Lane Change [cite: 331]

        // Ignition is S2 Bit 2 (16 + 2 = 18)
        position.set(Position.KEY_IGNITION, BitUtil.check(state, 2 * 8 + 2));
        position.set(Position.KEY_STATUS, state);

        buf.skipBytes(8); // Reserved bytes
    }

    private void sendResponse(
            Channel channel, SocketAddress remoteAddress,
            int version, ByteBuf id, short type, ByteBuf content) {

        if (channel != null) {
            int length = 2 + 2 + 1 + id.readableBytes() + 2 + 2 + 2;
            if (content != null) {
                length += content.readableBytes();
            }

            ByteBuf response = Unpooled.buffer(length);
            response.writeByte('@'); response.writeByte('@');
            response.writeShortLE(length);
            response.writeByte(version);
            response.writeBytes(id);
            response.writeShort(type);
            if (content != null) {
                response.writeBytes(content);
                content.release();
            }
            response.writeShortLE(
                    Checksum.crc16(Checksum.CRC16_X25, response.nioBuffer(0, response.writerIndex())));
            response.writeByte(0x0D); response.writeByte(0x0A);
            channel.writeAndFlush(new NetworkMessage(response, remoteAddress));
        }
    }

    private void sendResponse(
            Channel channel, SocketAddress remoteAddress, ByteBuf id, short type) {

        if (channel != null) {
            int length = 2 + 2 + id.readableBytes() + 2 + 4 + 8 + 2 + 2;

            ByteBuf response = Unpooled.buffer(length);
            response.writeByte('@'); response.writeByte('@');
            response.writeShortLE(length);
            response.writeBytes(id);
            response.writeShort(type);
            response.writeIntLE(0);
            for (int i = 0; i < 8; i++) {
                response.writeByte(0xff);
            }
            response.writeShortLE(
                    Checksum.crc16(Checksum.CRC16_X25, response.nioBuffer(0, response.writerIndex())));
            response.writeByte(0x0D); response.writeByte(0x0A);
            channel.writeAndFlush(new NetworkMessage(response, remoteAddress));
        }
    }

    private void decodeAlarm(Position position, int alarm) {
        switch (alarm) {
            case 0x01 -> position.addAlarm(Position.ALARM_OVERSPEED);
            case 0x02 -> position.addAlarm(Position.ALARM_LOW_POWER);
            case 0x03 -> position.addAlarm(Position.ALARM_TEMPERATURE);
            case 0x04 -> position.addAlarm(Position.ALARM_ACCELERATION);
            case 0x05 -> position.addAlarm(Position.ALARM_BRAKING);
            case 0x06 -> position.addAlarm(Position.ALARM_IDLE);
            case 0x07 -> position.addAlarm(Position.ALARM_TOW);
            case 0x08 -> position.addAlarm(Position.ALARM_HIGH_RPM);
            case 0x09 -> position.addAlarm(Position.ALARM_POWER_ON);
            case 0x0B -> position.addAlarm(Position.ALARM_LANE_CHANGE);
            case 0x0C -> position.addAlarm(Position.ALARM_CORNERING);
            case 0x0D -> position.addAlarm(Position.ALARM_FATIGUE_DRIVING);
            case 0x0E -> position.addAlarm(Position.ALARM_POWER_OFF);
            case 0x11 -> position.addAlarm(Position.ALARM_ACCIDENT);
            case 0x12 -> position.addAlarm(Position.ALARM_TAMPERING);
            case 0x16 -> position.set(Position.KEY_IGNITION, true);
            case 0x17 -> position.set(Position.KEY_IGNITION, false);
            case 0x1C -> position.addAlarm(Position.ALARM_VIBRATION);
        }
    }

    private Object decodeSc(
            Channel channel, SocketAddress remoteAddress, ByteBuf buf,
            int version, ByteBuf id, short type, DeviceSession deviceSession) {

        Position position = null;
        int count;

        switch (type) {

            case MSG_SC_HEARTBEAT:
                sendResponse(channel, remoteAddress, version, id, MSG_SC_HEARTBEAT_RESPONSE, null);
                return null;

            case MSG_SC_LOGIN:
            case MSG_SC_LOGOUT:
            case MSG_SC_GPS:
            case MSG_SC_ALARM:
            case MSG_SC_CURRENT_LOCATION:
            case MSG_SC_FUEL:
            case MSG_SC_COMPREHENSIVE:
                if (type == MSG_SC_LOGIN) {
                    ByteBuf response = Unpooled.buffer(10);
                    response.writeIntLE(0xFFFFFFFF);
                    response.writeShortLE(0);
                    response.writeIntLE((int) (System.currentTimeMillis() / 1000));
                    sendResponse(channel, remoteAddress, version, id, MSG_SC_LOGIN_RESPONSE, response);
                } else if (type == MSG_SC_GPS || type == MSG_SC_COMPREHENSIVE) {
                    buf.readUnsignedByte(); // historical
                    if (type == MSG_SC_COMPREHENSIVE) {
                        buf.readUnsignedIntLE(); // index
                    }
                } else if (type == MSG_SC_ALARM) {
                    ByteBuf response = Unpooled.buffer(10);
                    response.writeIntLE(buf.readIntLE()); // alarm index
                    sendResponse(channel, remoteAddress, version, id, MSG_SC_ALARM_RESPONSE, response);
                } else if (type == MSG_SC_CURRENT_LOCATION) {
                    buf.readUnsignedShortLE();
                }

                // buf.readUnsignedIntLE(); // ACC ON time
                // buf.readUnsignedIntLE(); // UTC time
                // long odometer = buf.readUnsignedIntLE();
                // long tripOdometer = buf.readUnsignedIntLE();
                // long fuelConsumption = buf.readUnsignedIntLE();
                // buf.readUnsignedShortLE(); // current fuel consumption
                // long status = buf.readUnsignedIntLE();
                // buf.skipBytes(8);

                Position statData = new Position();
                decodeStat(statData, buf);

                count = buf.readUnsignedByte();

                List<Position> positions = new LinkedList<>();

                for (int i = 0; i < count; i++) {
                    position = readPosition(deviceSession, buf);
                    position.getAttributes().putAll(statData.getAttributes()); // a copy: positions must not share one map
                    position.set(Position.KEY_ODOMETER, statData.getDouble(Position.KEY_ODOMETER));
                    position.set(Position.KEY_ODOMETER_TRIP, statData.getDouble(Position.KEY_ODOMETER_TRIP));
                    position.set(Position.KEY_FUEL_CONSUMPTION, statData.getLong(Position.KEY_FUEL_CONSUMPTION));
                    position.set(Position.KEY_STATUS, statData.getLong(Position.KEY_STATUS));
                    position.set(Position.KEY_IGNITION, statData.getBoolean(Position.KEY_IGNITION));
                    
                    positions.add(position);
                }

                // --- RPM Fix for 0x4001 ---
                if (type == MSG_SC_GPS && buf.readableBytes() >= 1) {
                    int rpmCount = buf.readUnsignedByte();
                    for (int i = 0; i < rpmCount; i++) {
                        if (buf.readableBytes() >= 2) {
                            int rpm = buf.readUnsignedShortLE();
                            if (!positions.isEmpty() && i < positions.size()) {
                                positions.get(i).set(Position.KEY_RPM, rpm);
                            }
                        }
                    }
                }

                if (type == MSG_SC_ALARM) {
                    int alarmCount = buf.readUnsignedByte();
                    for (int i = 0; i < alarmCount; i++) {
                        if (buf.readUnsignedByte() != 0) { // Alarm active flag
                            int event = buf.readUnsignedByte();
                            
                            // 1. READ THE VALUE (Correctly reading the 2-byte description)
                            int description = buf.readUnsignedShortLE(); // This contains Speed or G-Force
                            int threshold = buf.readUnsignedShortLE();   // The limit that was broken
                            
                            for (Position p : positions) {
                                decodeAlarm(p, event);
                                
                                // 2. SAVE EXTRA DATA based on event type
                                switch (event) {
                                    case 0x04: // Hard Acceleration
                                    case 0x05: // Hard Braking
                                    case 0x0B: // Lane Change
                                    case 0x0C: // Sharp Turn
                                        // High byte often contains G-value (unit 0.1g) or Speed depending on model
                                        int highByte = (description >> 8) & 0xFF;
                                        if (highByte != 0xFF) {
                                            // Store the intensity (e.g., 5 means 0.5g)
                                            p.set("eventIntensity", highByte * 0.1); 
                                        }
                                        break;
                                        
                                    case 0x11: // Crash
                                        // Low byte indicates direction: 00=Front, 01=Back, 02=Left, 03=Right
                                        int direction = description & 0xFF;
                                        String dirStr = switch(direction) {
                                            case 0 -> "Front";
                                            case 1 -> "Back";
                                            case 2 -> "Left";
                                            case 3 -> "Right";
                                            default -> "Unknown";
                                        };
                                        p.set("crashDirection", dirStr);
                                        break;
                                }
                            }
                        }
                    }
                } else if (type == MSG_SC_FUEL) {
                    for (Position p : positions) {
                        p.set(Position.PREFIX_ADC + 1, buf.readUnsignedShortLE());
                    }
                } else if (type == MSG_SC_COMPREHENSIVE) {
                    if (position == null) {
                        position = new Position(getProtocolName());
                        position.setDeviceId(deviceSession.getDeviceId());
                        getLastLocation(position, null);
                    }

                    while (buf.readableBytes() > 4) {
                        int tag = buf.readUnsignedShortLE();
                        int length = buf.readUnsignedShortLE();
                        switch (tag) {
                            case 0x0002 -> {
                                int pidCount = buf.readUnsignedByte();
                                for (int i = 0; i < pidCount; i++) {
                                    int pidTag = buf.readUnsignedShortLE();
                                    int pidLength = buf.readUnsignedShortLE();
                                    position.set("pid" + pidTag, ByteBufUtil.hexDump(buf.readSlice(pidLength)));
                                }
                            }
                            case 0x0004 -> buf.skipBytes(length); // supported data streams
                            case 0x0005 -> buf.skipBytes(length); // snapshot data
                            case 0x0006 -> {
                                buf.readUnsignedByte(); // fault flag
                                int faultCount = buf.readUnsignedByte();
                                for (int i = 1; i <= faultCount; i++) {
                                    position.set("fault" + i, buf.readUnsignedShortLE());
                                }
                            }
                            case 0x0007 -> {
                                buf.readUnsignedIntLE(); // alarm index
                                int alarmCount = buf.readUnsignedByte();
                                for (int i = 0; i < alarmCount; i++) {
                                    int alarmFlag = buf.readUnsignedByte();
                                    int event = buf.readUnsignedByte();
                                    if (alarmFlag > 0) {
                                        decodeAlarm(position, event);
                                    }
                                    buf.readUnsignedShortLE(); // description
                                    buf.readUnsignedShortLE(); // threshold
                                }
                            }
                            case 0x000B -> {
                                buf.readUnsignedByte(); // fault flag
                                int faultCount = buf.readUnsignedByte();
                                for (int i = 1; i <= faultCount; i++) {
                                    position.set("fault" + i, buf.readUnsignedIntLE());
                                }
                                buf.readUnsignedShortLE(); // mil status
                            }
                            case 0x0010 -> position.set(Position.KEY_DEVICE_TEMP, buf.readShortLE() / 10.0);
                            case 0x0011, 0x0012, 0x0013, 0x0014 ->
                                    position.set(Position.PREFIX_TEMP + (tag - 0x0010), buf.readShortLE() / 10.0);
                            case 0x0020 -> position.set(Position.KEY_POWER, buf.readUnsignedShortLE() / 100.0);
                            case 0x0021 -> position.set(Position.KEY_BATTERY, buf.readUnsignedShortLE() / 100.0);
                            default -> buf.skipBytes(length);
                        }
                    }
                }

                return positions.isEmpty() ? null : positions;

            case MSG_SC_GPS_SLEEP:
                buf.readUnsignedIntLE(); // device time
                return readPosition(deviceSession, buf);

            case MSG_SC_AGPS_REQUEST:
                return readPosition(deviceSession, buf);

            case MSG_SC_PID_DATA:
                position = createPosition(deviceSession);

                decodeStat(position, buf);

                buf.readUnsignedShortLE(); // sample rate
                decodeObd(position, buf, true);

                return position;

            case MSG_SC_G_SENSOR:
                position = createPosition(deviceSession);
                decodeStat(position, buf);
                buf.readUnsignedShortLE(); // sample rate
                
                count = buf.readUnsignedByte();
                StringBuilder data = new StringBuilder("[");
                
                // Threshold for detecting alarms from raw data (0.4g is standard)
                double ALARM_THRESHOLD = 0.4;
                boolean harshAccel = false;
                boolean harshBrake = false;
                boolean harshTurn = false;

                for (int i = 0; i < count; i++) {
                    if (i > 0) data.append(",");
                    
                    // Read Raw Values
                    double x = buf.readShortLE() * 0.015625; // Side-to-Side (Cornering)
                    double y = buf.readShortLE() * 0.015625; // Forward/Back (Accel/Brake)
                    double z = buf.readShortLE() * 0.015625; // Up/Down (Gravity)

                    // Build JSON string
                    data.append(String.format("[%.4f,%.4f,%.4f]", x, y, z));

                    // --- ANALYZE FOR ALARMS ---
                    // Y-Axis: Negative = Braking, Positive = Acceleration
                    if (y > ALARM_THRESHOLD) harshAccel = true;
                    if (y < -ALARM_THRESHOLD) harshBrake = true;
                    
                    // X-Axis: Absolute value > Threshold = Cornering
                    if (Math.abs(x) > ALARM_THRESHOLD) harshTurn = true;
                }
                data.append("]");
                
                position.set(Position.KEY_G_SENSOR, data.toString());

                // Trigger Alarms if detected in the raw data
                if (harshAccel) position.addAlarm(Position.ALARM_ACCELERATION);
                if (harshBrake) position.addAlarm(Position.ALARM_BRAKING);
                if (harshTurn) position.addAlarm(Position.ALARM_CORNERING);

                return position;

            case MSG_SC_DTCS_PASSENGER:
            case MSG_SC_DTCS_COMMERCIAL:
                position = createPosition(deviceSession);

                decodeStat(position, buf);

                buf.readUnsignedByte(); // flag (Stored vs Pending)

                count = buf.readUnsignedByte();
                StringBuilder codes = new StringBuilder();
                
                for (int i = 0; i < count; i++) {
                    if (type == MSG_SC_DTCS_COMMERCIAL) {
                        // Commercial uses 4 bytes: SPN (2 bytes) + Attributes (1 byte) + Count (1 byte)
                        int spn = buf.readUnsignedShortLE();
                        buf.readUnsignedByte(); // attribute/FMI
                        buf.readUnsignedByte(); // occurrence count
                        
                        // Look up the description
                        String desc = COMMERCIAL_DTCS.getOrDefault(spn, "SPN " + spn);
                        codes.append(desc).append(", ");
                        
                    } else {
                        // Passenger uses 2 bytes: Code
                        int codeRaw = buf.readUnsignedShortLE();
                        
                        // Decode the prefix (P, C, B, U) based on high bits
                        // 0x0... = P, 0x4... = C, 0x8... = B, 0xC... = U [cite: 365]
                        char prefix;
                        int highNibble = (codeRaw >> 12) & 0xF;
                        if (highNibble >= 0xC) prefix = 'U';
                        else if (highNibble >= 0x8) prefix = 'B';
                        else if (highNibble >= 0x4) prefix = 'C';
                        else prefix = 'P';
                        
                        // Mask off the prefix bits to get the number
                        int codeNum = codeRaw & 0x3FFF; 
                        String formattedCode = String.format("%c%04X", prefix, codeNum);
                        
                        // Look up description
                        String desc = PASSENGER_DTCS.getOrDefault(codeRaw, formattedCode);
                        codes.append(desc).append(", ");
                    }
                }
                
                if (codes.length() > 0) {
                    // Remove trailing comma
                    codes.setLength(codes.length() - 2);
                    position.set(Position.KEY_DTCS, codes.toString());
                }

                return position;

            case MSG_SC_OBD_DATA:
                position = createPosition(deviceSession);

                decodeStat(position, buf);

                buf.readUnsignedByte(); // flag
                decodeObd(position, buf, false);

                return position;

            case MSG_SC_CELL:
                position = createPosition(deviceSession);

                decodeStat(position, buf);

                position.setNetwork(new Network(
                        CellTower.fromLacCid(getConfig(), buf.readUnsignedShortLE(), buf.readUnsignedShortLE())));

                return position;

           case MSG_SC_SET_RESPONSE:
                // The answer to a 0x2001 "set parameters" sent from the platform
                // (a Traccar custom command). Kept whole, as hex, for the platform
                // to decode: it becomes a standard commandResult event.
                position = createPosition(deviceSession);
                position.set(Position.KEY_RESULT, "a001:" + contentHex(buf));
                return position;

           case MSG_SC_QUERY_RESPONSE:
                position = createPosition(deviceSession);

                // The whole answer as hex too: most values are binary (U8, U16)
                // and do not survive the ASCII reading below. Taken before the
                // loop moves the reader index.
                position.set(Position.KEY_RESULT, "a002:" + contentHex(buf));

                buf.readUnsignedShortLE(); // index
                buf.readUnsignedByte(); // response count
                buf.readUnsignedByte(); // response index

                int failureCount = buf.readUnsignedByte();
                for (int i = 0; i < failureCount; i++) {
                    buf.readUnsignedShortLE(); // skip failure tags
                }

                int successCount = buf.readUnsignedByte();
                for (int i = 0; i < successCount; i++) {
                    int tag = buf.readUnsignedShortLE();// Read the Tag ID [cite: 848]
                    int len = buf.readUnsignedShortLE(); // Read the Length
                    ByteBuf value = buf.readSlice(len);
                    String content = value.toString(StandardCharsets.US_ASCII).trim();

                    // Map specific tags to Traccar attributes
                    switch (tag) {
                        case 0x2001: // Vehicle VIN [cite: 848]
                            position.set(Position.KEY_VIN, content);
                            break;
                        case 0x2201: // Firmware Version [cite: 848]
                            position.set(Position.KEY_VERSION_FW, content);
                            break;
                        case 0x2202: // Hardware Version [cite: 848]
                            position.set(Position.KEY_VERSION_HW, content);
                            break;
                        case 0x1703: // IMEI [cite: 838]
                            position.set("imei", content);
                            break;
                        case 0x1706: // ICCID (Sim Card ID) [cite: 838]
                            position.set(Position.KEY_ICCID, content);
                            break;
                        case 0x2801: // Work Mode (1 Byte)
                            // From the value itself: buf.readUnsignedByte() here
                            // took the byte after it, the next tag's first byte.
                            int mode = len > 0 ? value.getUnsignedByte(0) : -1;
                            String modeStr = switch(mode) {
                                case 0 -> "Passenger";
                                case 1 -> "HeavyDuty";
                                case 2 -> "Tracker";
                                default -> "Unknown (" + mode + ")";
                            };
                            position.set("workMode", modeStr);
                            break;
                        default:
                            // Every value is in KEY_RESULT, as hex, set above.
                            break;
                    }
                }

                return position;

            case MSG_SC_SWITCH_RESPONSE:
                // The answer to a 0x3004 relay command (cut / restore): cmd_seq,
                // action count, then action + success flag per action. Kept whole,
                // as hex, like 0xA001, for the platform to read.
                position = createPosition(deviceSession);
                position.set(Position.KEY_RESULT, "b004:" + contentHex(buf));
                return position;

            default:
                return null;

        }
    }

    private Object decodeCc(
            Channel channel, SocketAddress remoteAddress, ByteBuf buf,
            int version, ByteBuf id, short type, DeviceSession deviceSession) {

        if (type == MSG_CC_HEARTBEAT) {

            sendResponse(channel, remoteAddress, version, id, MSG_CC_HEARTBEAT_RESPONSE, null);

            buf.readUnsignedByte(); // 0x01 for history
            int count = buf.readUnsignedByte();

            List<Position> positions = new LinkedList<>();

            for (int i = 0; i < count; i++) {
                Position position = readPosition(deviceSession, buf);

                position.set(Position.KEY_STATUS, buf.readUnsignedIntLE());
                position.set(Position.KEY_BATTERY, buf.readUnsignedByte());
                position.set(Position.KEY_ODOMETER, buf.readUnsignedIntLE());

                buf.readUnsignedByte(); // geo-fencing id
                buf.readUnsignedByte(); // geo-fencing flags
                buf.readUnsignedByte(); // additional flags

                position.setNetwork(new Network(
                        CellTower.fromLacCid(getConfig(), buf.readUnsignedShortLE(), buf.readUnsignedShortLE())));

                positions.add(position);
            }

            return positions;

        } else if (type == MSG_CC_LOGIN) {

            sendResponse(channel, remoteAddress, version, id, MSG_CC_LOGIN_RESPONSE, null);

            Position position = readPosition(deviceSession, buf);

            position.set(Position.KEY_STATUS, buf.readUnsignedIntLE());
            position.set(Position.KEY_BATTERY, buf.readUnsignedByte());
            position.set(Position.KEY_ODOMETER, buf.readUnsignedIntLE());

            buf.readUnsignedByte(); // geo-fencing id
            buf.readUnsignedByte(); // geo-fencing flags
            buf.readUnsignedByte(); // additional flags

            // GSM_CELL_CODE
            // STR_Z - firmware version
            // STR_Z - hardware version

            return position;

        }

        return null;
    }

    private Object decodeMpip(
            Channel channel, SocketAddress remoteAddress, ByteBuf buf,
            int version, ByteBuf id, short type, DeviceSession deviceSession) {

        if (type == 0x4001) {

            sendResponse(channel, remoteAddress, version, id, type, null);

            return readPosition(deviceSession, buf);

        } else if (type == 0x2001) {

            sendResponse(channel, remoteAddress, id, (short) 0x1001);

            buf.readUnsignedIntLE(); // index
            buf.readUnsignedIntLE(); // unix time
            buf.readUnsignedByte();

            return readPosition(deviceSession, buf);

        } else if (type == 0x4201 || type == 0x4202 || type == 0x4206) {

            return readPosition(deviceSession, buf);

        } else if (type == 0x4204) {

            List<Position> positions = new LinkedList<>();

            for (int i = 0; i < 8; i++) {
                Position position = readPosition(deviceSession, buf);
                buf.skipBytes(31);
                positions.add(position);
            }

            return positions;

        }

        return null;
    }

    @Override
    protected Object decode(
            Channel channel, SocketAddress remoteAddress, Object msg) throws Exception {

        ByteBuf buf = (ByteBuf) msg;

        int header = buf.readUnsignedShortLE();
        buf.readUnsignedShortLE(); // length

        int version = -1;
        if (header == 0x4040) {
            version = buf.readUnsignedByte();
        }

        ByteBuf id = buf.readSlice(20);
        short type = buf.readShort();

        DeviceSession deviceSession = getDeviceSession(
                channel, remoteAddress, id.toString(StandardCharsets.US_ASCII).trim());
        if (deviceSession == null) {
            return null;
        }

        return switch (version) {
            case -1 -> decodeMpip(channel, remoteAddress, buf, version, id, type, deviceSession);
            case 3, 4 -> decodeSc(channel, remoteAddress, buf, version, id, type, deviceSession);
            default -> decodeCc(channel, remoteAddress, buf, version, id, type, deviceSession);
        };
    }

}
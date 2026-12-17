/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC 
 * Copyright 2020-2026 David Xanatos, xanasoft.com
 *
 * This program is free software: you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation, either version 3 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

// Version Information

#ifndef _MY_VERSION_H
#define _MY_VERSION_H

#define STR2(X) #X
#define STR(X) STR2(X)

#define VERSION_MJR		5
#define VERSION_MIN 	74
#define VERSION_REV 	2
#define VERSION_UPD 	0

#if VERSION_UPD > 0
  #define MY_VERSION_BINARY VERSION_MJR,VERSION_MIN,VERSION_REV,VERSION_UPD
  #define MY_VERSION_STRING STR(VERSION_MJR.VERSION_MIN.VERSION_REV.VERSION_UPD)
#else
  #define MY_VERSION_BINARY VERSION_MJR,VERSION_MIN,VERSION_REV
  #define MY_VERSION_STRING STR(VERSION_MJR.VERSION_MIN.VERSION_REV)
#endif
#define MY_ABI_VERSION  0x57230

#define MY_PRODUCT_NAME_STRING  "Archival Sandboxes"
#define MY_COMPANY_NAME_STRING  "Archival, Inc."
#define MY_COPYRIGHT_STRING     "Copyright © 2020-2026 by David Xanatos (xanasoft.com)"
#define MY_COPYRIGHT_STRING_OLD "Copyright © 2004-2020 by Sandboxie Holdings, LLC"

#define ASBX_NAME               L"Asbx"
#define ASBX                    L"ASBX"

#define ASBX_RID                100 // must be between 80 and 111 inclusive

#define ASBX_SID_DOMAIN         L"Archival Sandboxes"

#define ASBX_USER			L"Asbx"

#define ASBX_BOXED_             ASBX L"_BOXED_"
#define ASBX_BOXED_LEN          (4 + 7)

#define ASBX_INI           L"ArchivalSandboxes.ini"

#define ASBXDRV                 L"AsbxDrv"
#define ASBXDRV_SYS             L"AsbxDrv.sys"

#define ASBXSVC                 L"AsbxSvc"
#define ASBXSVC_EXE             L"AsbxSvc.exe"

#define START_EXE               L"AsbxStart.exe"

#define ASBXDLL                 L"AsbxDll"

#define ASBXMSG_DLL             L"AsbxMsg.dll"
#define ASBX_IN_MSGS            L"ASBX"

#define ASBXINI                 L"AsbxIni"
#define ASBXINI_EXE             L"AsbxIni.exe"

#define FILTER_ALTITUDE         L"89713"

#define OPTIONAL_VALUE(x,y)     VALUE x, y

#endif	// _MY_VERSION_H

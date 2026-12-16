/*
 * Copyright 2022-2023 David Xanatos, xanasoft.com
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

//---------------------------------------------------------------------------
// USER Proxy Server
//---------------------------------------------------------------------------


#ifndef _MY_USERWIRE_H
#define _MY_USERWIRE_H


//---------------------------------------------------------------------------
// Defines
//---------------------------------------------------------------------------


enum {

    USER_SHELL_EXEC = 1,
    USER_MAX_REQUEST_CODE
};


//---------------------------------------------------------------------------
// Shell Execute
//---------------------------------------------------------------------------


struct tagUSER_SHELL_EXEC_REQ
{
    ULONG msgid;
    
    ULONG FileNameOffset;
};


//struct tagUSER_SHELL_EXEC_RPL
//{
//    ULONG status;
//    ULONG error;
//};

typedef struct tagUSER_SHELL_EXEC_REQ USER_SHELL_EXEC_REQ;
//typedef struct tagUSER_SHELL_EXEC_RPL USER_SHELL_EXEC_RPL;

//---------------------------------------------------------------------------


#endif /* _MY_USERWIRE_H */

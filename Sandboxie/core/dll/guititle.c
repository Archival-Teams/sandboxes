/*
 * Copyright 2004-2020 Sandboxie Holdings, LLC 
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
// GUI Services
//---------------------------------------------------------------------------

#include "dll.h"

#include "gui_p.h"


//---------------------------------------------------------------------------
// Variables
//---------------------------------------------------------------------------


//
// Archival Sandboxes never alters the titles of sandboxed windows.
// The helpers below are kept as pass-throughs for the GUI hooks that call them.
//

BOOLEAN Gui_DisableTitle = TRUE;


//---------------------------------------------------------------------------
// Gui_InitTitle
//---------------------------------------------------------------------------


_FX BOOLEAN Gui_InitTitle(HMODULE module)
{
    return TRUE;
}


//---------------------------------------------------------------------------
// Gui_ShouldCreateTitle
//---------------------------------------------------------------------------


_FX BOOLEAN Gui_ShouldCreateTitle(HWND hWnd)
{
    return FALSE;
}


//---------------------------------------------------------------------------
// Gui_CreateTitleW
//---------------------------------------------------------------------------


_FX WCHAR *Gui_CreateTitleW(const WCHAR *oldTitle)
{
    return (WCHAR *)oldTitle;
}


//---------------------------------------------------------------------------
// Gui_CreateTitleA
//---------------------------------------------------------------------------


_FX UCHAR *Gui_CreateTitleA(const UCHAR *oldTitle)
{
    return (UCHAR *)oldTitle;
}


//---------------------------------------------------------------------------
// Gui_FixTitleW
//---------------------------------------------------------------------------


_FX int Gui_FixTitleW(HWND hWnd, WCHAR *lpWindowTitle, int len)
{
    return len;
}


//---------------------------------------------------------------------------
// Gui_FixTitleA
//---------------------------------------------------------------------------


_FX int Gui_FixTitleA(HWND hWnd, UCHAR *lpWindowTitle, int len)
{
    return len;
}

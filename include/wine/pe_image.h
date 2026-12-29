/*
 * Layout of the PE sections that are kept in the shared file of an image mapping
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#ifndef __WINE_WINE_PE_IMAGE_H
#define __WINE_WINE_PE_IMAGE_H

/* The file data of a section can only be mapped if its offset is page aligned. Linkers align it to 0x200 by
 * default, so each process would read the section into memory of its own. The server puts large read-only
 * sections of dlls in the shared file instead. ntdll and the server have to agree on the layout. */
static inline int is_image_section_copied( const IMAGE_SECTION_HEADER *sec, unsigned int image_charact )
{
    if (!(image_charact & IMAGE_FILE_DLL)) return 0;
    if (sec->Characteristics & IMAGE_SCN_MEM_WRITE) return 0;
    if (sec->SizeOfRawData < 0x100000) return 0;
    return (sec->PointerToRawData & 0xe00) != 0;
}

#endif  /* __WINE_WINE_PE_IMAGE_H */

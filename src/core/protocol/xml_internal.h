#ifndef NA_XML_INTERNAL_H
#define NA_XML_INTERNAL_H

#include "protocol/protocol.h"

bool na_xml_chars_valid(const char* text, size_t len);
bool na_xml_fragment_valid(const char* xml);
bool na_xml_document_valid(const char* xml);

#endif

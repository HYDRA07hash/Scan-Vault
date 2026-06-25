import xml.etree.ElementTree as ET
import logging

logger = logging.getLogger(__name__)

def extract_office_metadata(zip_file) -> dict:
    """
    Extracts core and application metadata from docProps/core.xml and docProps/app.xml.
    This uses a namespace-aware split to identify tags independently of their
    XML namespace schema URL prefix (e.g. <dc:creator> maps to local tag 'creator').
    
    Args:
        zip_file: An opened zipfile.ZipFile object.
        
    Returns:
        A metadata dictionary mapped to unified keys.
    """
    meta = {
        "author": "",
        "last_modified_by": "",
        "application": "",
        "company": "",
        "created": "",
        "modified": "",
        "title": "",
        "subject": ""
    }

    # 1. Extract from docProps/core.xml
    if "docProps/core.xml" in zip_file.namelist():
        try:
            core_content = zip_file.read("docProps/core.xml")
            root = ET.fromstring(core_content)
            for elem in root.iter():
                local_tag = elem.tag.split("}")[-1]
                if local_tag == "creator":
                    meta["author"] = (elem.text or "").strip()
                elif local_tag == "lastModifiedBy":
                    meta["last_modified_by"] = (elem.text or "").strip()
                elif local_tag == "created":
                    meta["created"] = (elem.text or "").strip()
                elif local_tag == "modified":
                    meta["modified"] = (elem.text or "").strip()
                elif local_tag == "title":
                    meta["title"] = (elem.text or "").strip()
                elif local_tag == "subject":
                    meta["subject"] = (elem.text or "").strip()
        except Exception as e:
            logger.warning("Failed to extract core metadata properties: %s", e)

    # 2. Extract from docProps/app.xml
    if "docProps/app.xml" in zip_file.namelist():
        try:
            app_content = zip_file.read("docProps/app.xml")
            root = ET.fromstring(app_content)
            for elem in root.iter():
                local_tag = elem.tag.split("}")[-1]
                if local_tag == "Application":
                    meta["application"] = (elem.text or "").strip()
                elif local_tag == "Company":
                    meta["company"] = (elem.text or "").strip()
        except Exception as e:
            logger.warning("Failed to extract application metadata properties: %s", e)

    return meta

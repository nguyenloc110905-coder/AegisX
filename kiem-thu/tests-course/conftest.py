import hashlib
import pytest


@pytest.fixture(autouse=True)
def course_case(request, record_property):
    selector = "/".join(request.node.path.parts[-2:]) + "::" + request.node.name
    case = "COURSE-WB-" + hashlib.sha256(selector.encode()).hexdigest()[:12].upper()
    record_property("case_id", case)
    record_property("design", request.node.function.__doc__ or request.node.originalname)
